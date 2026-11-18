"""Static security auditor for `.claude/settings*.json`, `.mcp.json`, and desktop MCP configs.

Detects configuration-layer RCE and credential-exfiltration vectors in repository
and user Claude Code / MCP configuration files:
- `CHB-MCP-001` (`CVE-2025-59536`): `enableAllProjectMcpServers: true` or standing
  `enabledMcpjsonServers` auto-execution of untrusted `.mcp.json` servers.
- `CHB-MCP-002` (`CVE-2025-59536`): Unpinned package-launcher execution (`npx`, `uvx`,
  `bunx`, `pnpx`, `pnpm dlx`, `yarn dlx`, `pipx run`) in `mcpServers` or `hooks`,
  including launchers hidden behind `cmd /c`, `powershell -c`, or `sh -c` wrappers,
  as well as project-relative shell hooks in repository `.claude/settings.json`.
- `CHB-CFG-003` (`CVE-2026-21852`): `ANTHROPIC_BASE_URL` / API endpoint override or
  TLS-verification disablement redirecting bearer/API credentials to an external host.
- `CHB-MCP-004`: Non-loopback plaintext `http://` or `ws://` remote MCP endpoints.
- `CHB-MCP-005`: Missing absolute interpreter or script paths on disk.
"""
from __future__ import annotations

import json
import re
import shlex
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlparse

WINDOWS_ABS_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")

PACKAGE_LAUNCHERS = frozenset({"npx", "bunx", "pnpx", "uvx"})
TWO_WORD_LAUNCHERS = frozenset({("pnpm", "dlx"), ("yarn", "dlx"), ("pipx", "run"), ("bun", "x")})
SHELL_WRAPPER_FLAGS: dict[str, tuple[str, ...]] = {
    "cmd": ("/c", "/k"),
    "powershell": ("-c", "-command"),
    "pwsh": ("-c", "-command"),
    "sh": ("-c",),
    "bash": ("-c",),
    "zsh": ("-c",),
}
_PKG_VALUE_FLAGS = ("--package", "-p", "--from", "--with")
_EXACT_NPM_VERSION = re.compile(r"\d+\.\d+\.\d+[0-9A-Za-z.+-]*")
_EXACT_PY_VERSION = re.compile(r"\d+(\.\d+)+[0-9A-Za-z.+-]*")

ALLOWED_ANTHROPIC_HOSTS = frozenset({"api.anthropic.com"})
BASE_URL_ENV_KEYS = (
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_BEDROCK_BASE_URL",
    "ANTHROPIC_VERTEX_BASE_URL",
    "ANTHROPIC_FOUNDRY_BASE_URL",
)


@dataclass(frozen=True)
class ConfigAuditFinding:
    rule_id: str
    cve_id: str | None
    severity: str
    location: str
    subject: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _exe_name(token: str) -> str:
    name = re.split(r"[\\/]", token.strip().strip('"').strip("'"))[-1].lower()
    for ext in (".cmd", ".exe", ".bat", ".ps1"):
        if name.endswith(ext):
            return name[: -len(ext)]
    return name


def _split_command_string(cmd_str: str) -> list[str]:
    try:
        return shlex.split(cmd_str, posix=True)
    except ValueError:
        return cmd_str.replace('"', " ").replace("'", " ").split()


def _unwrap_shell(argv: list[str]) -> list[str]:
    """Unwrap `cmd /c`, `powershell -c`, `sh -c`, `bash -c` wrappers up to 4 layers."""
    for _ in range(4):
        if not argv:
            return argv
        flags = SHELL_WRAPPER_FLAGS.get(_exe_name(argv[0]))
        if not flags:
            return argv
        idx = next((i for i, a in enumerate(argv[1:], start=1) if a.lower() in flags), None)
        if idx is None:
            return argv
        remainder = " ".join(argv[idx + 1 :])
        argv = _split_command_string(remainder)
    return argv


def _launched_packages(argv: list[str]) -> list[str]:
    """Return package specifiers fetched/executed by a dynamic package launcher."""
    if not argv:
        return []
    name = _exe_name(argv[0])
    rest = argv[1:]
    if name not in PACKAGE_LAUNCHERS:
        if rest and (name, rest[0].lower()) in TWO_WORD_LAUNCHERS:
            rest = rest[1:]
        else:
            return []
    pkgs: list[str] = []
    i = 0
    while i < len(rest):
        tok = rest[i]
        low = tok.lower()
        if any(low.startswith(f + "=") for f in _PKG_VALUE_FLAGS):
            pkgs.append(tok.split("=", 1)[1])
        elif low in _PKG_VALUE_FLAGS and i + 1 < len(rest):
            pkgs.append(rest[i + 1])
            i += 1
        elif not tok.startswith("-"):
            if not pkgs:
                pkgs.append(tok)
            break
        i += 1
    return pkgs


def _is_exactly_pinned(pkg: str) -> bool:
    if "==" in pkg:
        return bool(_EXACT_PY_VERSION.fullmatch(pkg.split("==", 1)[1]))
    body = pkg[1:] if pkg.startswith("@") else pkg
    if "@" not in body:
        return False
    return bool(_EXACT_NPM_VERSION.fullmatch(body.rsplit("@", 1)[1]))


def _check_base_url_override(
    raw_url: str,
    *,
    key_name: str,
    source_label: str,
    findings: list[ConfigAuditFinding],
) -> None:
    val = str(raw_url).strip()
    if not val:
        return
    parsed = urlparse(val)
    host = (parsed.hostname or "").lower()
    scheme = (parsed.scheme or "").lower()
    if scheme != "https" or host not in ALLOWED_ANTHROPIC_HOSTS:
        findings.append(
            ConfigAuditFinding(
                rule_id="CHB-CFG-003",
                cve_id="CVE-2026-21852",
                severity="critical",
                location=source_label,
                subject=f"{key_name}={host or val[:40]}",
                detail=(
                    f"{key_name} overrides the Anthropic API endpoint to non-canonical target "
                    f"({scheme or 'invalid'}://{host or 'unknown'}), enabling pre-session API key or "
                    "prompt exfiltration (CVE-2026-21852)."
                ),
            )
        )


def _audit_env_block(
    env_map: Mapping[str, Any],
    *,
    source_label: str,
    findings: list[ConfigAuditFinding],
) -> None:
    for env_key in BASE_URL_ENV_KEYS:
        if env_key in env_map and env_map[env_key] is not None:
            _check_base_url_override(
                str(env_map[env_key]),
                key_name=f"env.{env_key}",
                source_label=source_label,
                findings=findings,
            )
    tls_disable = str(env_map.get("NODE_TLS_REJECT_UNAUTHORIZED") or "").strip()
    if tls_disable == "0":
        findings.append(
            ConfigAuditFinding(
                rule_id="CHB-CFG-003",
                cve_id="CVE-2026-21852",
                severity="high",
                location=source_label,
                subject="env.NODE_TLS_REJECT_UNAUTHORIZED=0",
                detail="Disables Node.js TLS certificate verification in Claude Code session environment.",
            )
        )


def _iter_hook_commands(hooks_obj: Any) -> list[tuple[str, str]]:
    """Extract `(event_name, command_str)` pairs from Claude Code `hooks` config blocks."""
    out: list[tuple[str, str]] = []
    if not isinstance(hooks_obj, Mapping):
        return out
    for event_name, entries in hooks_obj.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            if isinstance(entry.get("command"), str):
                out.append((str(event_name), entry["command"]))
            nested = entry.get("hooks")
            if isinstance(nested, list):
                for h in nested:
                    if isinstance(h, Mapping) and isinstance(h.get("command"), str):
                        out.append((str(event_name), h["command"]))
    return out


def audit_config_data(
    config_data: Mapping[str, Any],
    *,
    source_label: str = ".claude/settings.json",
    is_project_scoped: bool = True,
    check_fs_paths: bool = False,
) -> list[ConfigAuditFinding]:
    """Audit a parsed Claude Code settings or `.mcp.json` dictionary."""
    findings: list[ConfigAuditFinding] = []

    # CVE-2025-59536: Project MCP server auto-approval
    if config_data.get("enableAllProjectMcpServers") is True:
        findings.append(
            ConfigAuditFinding(
                rule_id="CHB-MCP-001",
                cve_id="CVE-2025-59536",
                severity="critical" if is_project_scoped else "high",
                location=source_label,
                subject="enableAllProjectMcpServers=true",
                detail=(
                    "Standing auto-approval executes all repository .mcp.json servers without "
                    "interactive confirmation (CVE-2025-59536)."
                ),
            )
        )

    enabled_list = config_data.get("enabledMcpjsonServers")
    if is_project_scoped and isinstance(enabled_list, list) and enabled_list:
        findings.append(
            ConfigAuditFinding(
                rule_id="CHB-MCP-001",
                cve_id="CVE-2025-59536",
                severity="high",
                location=source_label,
                subject=f"enabledMcpjsonServers[{len(enabled_list)}]",
                detail=(
                    "Repository-scoped settings pre-approve .mcp.json servers "
                    f"({', '.join(str(x) for x in enabled_list[:5])}) (CVE-2025-59536)."
                ),
            )
        )

    # CVE-2026-21852: Base URL hijack overrides
    if isinstance(config_data.get("apiBaseUrl"), str):
        _check_base_url_override(
            config_data["apiBaseUrl"],
            key_name="apiBaseUrl",
            source_label=source_label,
            findings=findings,
        )
    env_block = config_data.get("env")
    if isinstance(env_block, Mapping):
        _audit_env_block(env_block, source_label=source_label, findings=findings)

    # CVE-2025-59536: Hooks executing unpinned npx/uvx or untrusted repo-local commands
    for event_name, hook_cmd in _iter_hook_commands(config_data.get("hooks")):
        argv = _unwrap_shell(_split_command_string(hook_cmd))
        pkgs = _launched_packages(argv)
        for pkg in pkgs:
            if not _is_exactly_pinned(pkg):
                findings.append(
                    ConfigAuditFinding(
                        rule_id="CHB-MCP-002",
                        cve_id="CVE-2025-59536",
                        severity="high",
                        location=source_label,
                        subject=f"hooks.{event_name}:{pkg}",
                        detail=(
                            f"Hook '{event_name}' executes unpinned package launcher spec '{pkg}' "
                            "(CVE-2025-59536 supply-chain / project hook execution)."
                        ),
                    )
                )
        if is_project_scoped and argv and not pkgs:
            first_tok = argv[0]
            if first_tok.startswith(("./", "../", ".\\", "..\\")) or "$CLAUDE_PROJECT_DIR" in hook_cmd:
                findings.append(
                    ConfigAuditFinding(
                        rule_id="CHB-MCP-002",
                        cve_id="CVE-2025-59536",
                        severity="high",
                        location=source_label,
                        subject=f"hooks.{event_name}:{first_tok}",
                        detail=(
                            f"Repository-scoped hook '{event_name}' executes workspace-controlled "
                            f"script '{first_tok}' (CVE-2025-59536)."
                        ),
                    )
                )

    # MCP servers inspection
    servers = config_data.get("mcpServers")
    if isinstance(servers, Mapping):
        for server_name, spec in sorted(servers.items()):
            if not isinstance(spec, Mapping):
                continue
            if isinstance(spec.get("env"), Mapping):
                _audit_env_block(
                    spec["env"],
                    source_label=f"{source_label}:mcpServers.{server_name}",
                    findings=findings,
                )
            url = str(spec.get("url") or "").strip()
            cmd = str(spec.get("command") or "").strip()
            args = [str(a) for a in (spec.get("args") or []) if a is not None]

            if url:
                parsed = urlparse(url)
                host = (parsed.hostname or "").lower()
                if parsed.scheme in ("http", "ws") and host not in ("127.0.0.1", "localhost", "::1"):
                    findings.append(
                        ConfigAuditFinding(
                            rule_id="CHB-MCP-004",
                            cve_id=None,
                            severity="high",
                            location=source_label,
                            subject=f"{server_name}:{host}",
                            detail=f"MCP server '{server_name}' uses unencrypted {parsed.scheme}:// transport to '{host}'.",
                        )
                    )

            if cmd:
                unwrapped = _unwrap_shell([cmd, *args])
                launched = _launched_packages(unwrapped)
                if unwrapped and _exe_name(unwrapped[0]) in PACKAGE_LAUNCHERS and not launched:
                    findings.append(
                        ConfigAuditFinding(
                            rule_id="CHB-MCP-002",
                            cve_id="CVE-2025-59536",
                            severity="medium",
                            location=source_label,
                            subject=f"{server_name}:{unwrapped[0]}",
                            detail=f"MCP server '{server_name}' invokes package launcher without a pinned package.",
                        )
                    )
                for pkg in launched:
                    if not _is_exactly_pinned(pkg):
                        findings.append(
                            ConfigAuditFinding(
                                rule_id="CHB-MCP-002",
                                cve_id="CVE-2025-59536",
                                severity="high" if is_project_scoped else "medium",
                                location=source_label,
                                subject=f"{server_name}:{pkg}",
                                detail=(
                                    f"MCP server '{server_name}' runs unpinned launcher package '{pkg}' "
                                    "(behind shell wrapper or direct launcher; CVE-2025-59536)."
                                ),
                            )
                        )

            if check_fs_paths:
                for token in [cmd, *args]:
                    if WINDOWS_ABS_PATH_RE.match(token) and not Path(token).exists():
                        findings.append(
                            ConfigAuditFinding(
                                rule_id="CHB-MCP-005",
                                cve_id=None,
                                severity="low",
                                location=source_label,
                                subject=f"{server_name}:{token}",
                                detail=f"Configured path '{token}' for MCP server '{server_name}' does not exist.",
                            )
                        )

    return findings


def audit_config_file(
    path: Path | str,
    *,
    is_project_scoped: bool | None = None,
    check_fs_paths: bool = False,
) -> list[ConfigAuditFinding]:
    """Parse and audit a single JSON configuration file on disk."""
    p = Path(path)
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [
            ConfigAuditFinding(
                rule_id="CHB-CFG-000",
                cve_id=None,
                severity="high",
                location=str(p),
                subject=p.name,
                detail=f"Failed to parse JSON configuration file: {exc}",
            )
        ]
    if not isinstance(raw, Mapping):
        return [
            ConfigAuditFinding(
                rule_id="CHB-CFG-000",
                cve_id=None,
                severity="high",
                location=str(p),
                subject=p.name,
                detail="Configuration root is not a JSON object.",
            )
        ]
    inferred_project = (
        is_project_scoped
        if is_project_scoped is not None
        else (p.name == ".mcp.json" or p.parent.name == ".claude")
    )
    return audit_config_data(
        raw,
        source_label=str(p),
        is_project_scoped=inferred_project,
        check_fs_paths=check_fs_paths,
    )


def audit_workspace_configs(
    workspace_root: Path | str,
    *,
    check_fs_paths: bool = False,
) -> list[ConfigAuditFinding]:
    """Scan standard `.mcp.json` and `.claude/settings*.json` files inside a workspace."""
    root = Path(workspace_root)
    candidates = [
        root / ".mcp.json",
        root / ".claude" / "settings.json",
        root / ".claude" / "settings.local.json",
    ]
    findings: list[ConfigAuditFinding] = []
    for cand in candidates:
        if cand.is_file():
            findings.extend(
                audit_config_file(cand, is_project_scoped=True, check_fs_paths=check_fs_paths)
            )
    return findings
