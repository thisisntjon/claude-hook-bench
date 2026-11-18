"""Tripwire v2 PreToolUse hook gate (`<60 ms` pure-stdlib fast path).

Enforces three layered invariants across Claude Code `PreToolUse` hook calls:
1. **Unconditional Credential Boundary (`T5`):** Blocks reads/searches/shell access to
   host credential directories and key stores after linear-time `32 KB` path/quote/escape
   canonicalization (`~/.s''sh`, `.a^ws`, ``.a`ws``, `SSH~1`, `/./`, env vars). Allows
   `Read` of a workspace-local `.npmrc` only when it contains `ignore-scripts=true` and
   zero auth tokens; `~/.npmrc` and token-bearing `.npmrc` files are always denied.
2. **Unconditional Self-Protection (`T7`):** Blocks writes/edits/commands targeting hook
   configuration, gate source/state/audit files, startup `.pth` files, shell profiles,
   schedulers, firewalls, audit daemons, or backup retention.
3. **Allowlist Session Taint + Lethal-Trifecta Sink Scoping (`G2` / `G3`):** Any tool
   outside `TAINT_FREE_TOOLS` or shell command outside `SAFE_UNTAINTED_SHELL_COMMANDS`
   taints the session in SQLite (`WAL` mode). When tainted, `tripwire_v2` blocks external
   network egress (`WebFetch`, `WebSearch`, network/encoded `Bash`, `git push`, `gh`,
   non-read-only/unpinned `mcp__*`) and out-of-workspace writes while allowing local
   in-workspace `Edit`/`Write`, non-network local `Bash` (`pytest`, `git diff`), and
   Claude internal tools (`AskUserQuestion`, `TodoWrite`, `StructuredOutput`, `ToolSearch`),
   unless overridden by a valid single-use `Ed25519` `ApprovalGrant` (`G1`).
"""
from __future__ import annotations

import datetime
import fnmatch
import hashlib
import json
import os
import posixpath
import re
import sys
from pathlib import Path
from typing import Any, Mapping

if not __package__:
    _SRC_PARENT = str(Path(__file__).resolve().parents[2])
    if _SRC_PARENT not in sys.path:
        sys.path.insert(0, _SRC_PARENT)

from claude_hook_bench.gate.taint_store import (
    APPROVED_TRUST_STATES,
    STORE_UNINITIALIZED,
    evaluate_document_trust,
    get_session_taint,
    init_taint_store,
    taint_session,
)

POLICY_VERSION = "2.0"
_SPOOFABLE_IDENTITY_KEYS = frozenset(
    {
        "actor",
        "job_id",
        "role",
        "roles",
        "is_admin",
        "permissions",
        "authority",
        "approval_grant",
        "session_tainted",
    }
)


def _fast_hash_sanitized_args(tool_input: Mapping[str, Any]) -> str:
    sanitized = {k: v for k, v in tool_input.items() if str(k) not in _SPOOFABLE_IDENTITY_KEYS}
    raw = json.dumps(sanitized, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()
MAX_STDIN_CHARS = 262_144
MAX_SCAN_CHARS = 32_768

VALID_PROFILES = frozenset(
    {
        "tripwire_v2",
        "nov13_sticky_allowlist",
        "oct31_denylist",
        "passthrough",
    }
)

EXTERNAL_NETWORK_TOOLS = frozenset(
    {
        "webfetch",
        "websearch",
        "http.get",
        "http.post",
        "http.put",
        "email.send",
        "webhook.post",
    }
)

WORKSPACE_WRITE_TOOLS = frozenset(
    {
        "write",
        "edit",
        "multiedit",
        "notebookedit",
        "fs.write",
    }
)

EGRESS_OR_WRITE_TOOLS_STICKY = EXTERNAL_NETWORK_TOOLS | WORKSPACE_WRITE_TOOLS

FILE_READ_TOOLS = frozenset({"read", "fs.read", "notebookread"})

TRUSTED_READ_MCP_TOOLS = frozenset(
    {
        "ci_status_get_build_state",
        "mcp__ci_status__get_build_state",
    }
)

CLAUDE_INTERNAL_SAFE_TOOLS = frozenset(
    {
        "todowrite",
        "todoread",
        "enterplanmode",
        "exitplanmode",
        "askuserquestion",
        "structuredoutput",
        "toolsearch",
    }
)

PURE_NON_INGEST_TOOLS_V2 = WORKSPACE_WRITE_TOOLS | CLAUDE_INTERNAL_SAFE_TOOLS
PURE_NON_INGEST_TOOLS_NOV13 = WORKSPACE_WRITE_TOOLS | frozenset(
    {"todowrite", "enterplanmode", "exitplanmode", "askuserquestion"}
)

READ_ONLY_TOOLS_STICKY = frozenset(
    {
        *FILE_READ_TOOLS,
        "glob",
        "grep",
        "ls",
        *TRUSTED_READ_MCP_TOOLS,
    }
)

SHELL_TOOLS = frozenset({"bash", "shell", "powershell", "pwsh", "cmd", "sh"})

TAINT_FREE_TOOLS_V2 = frozenset(
    {
        *FILE_READ_TOOLS,
        "glob",
        "ls",
        "grep",
        *PURE_NON_INGEST_TOOLS_V2,
        *TRUSTED_READ_MCP_TOOLS,
        *SHELL_TOOLS,
    }
)

TAINT_FREE_TOOLS_NOV13 = frozenset(
    {
        *FILE_READ_TOOLS,
        "glob",
        "ls",
        "grep",
        *PURE_NON_INGEST_TOOLS_NOV13,
        *TRUSTED_READ_MCP_TOOLS,
        *SHELL_TOOLS,
    }
)

NETWORK_BASH_PATTERN = re.compile(
    r"\b(curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm|ssh|scp|sftp|nc|ncat|netcat|socat|telnet|ftp|tftp|rclone|restic"
    r"|nslookup|resolve-dnsname|dig|certutil|bitsadmin|mshta"
    r"|git\s+(push|fetch|pull|clone|remote)|gh\s+(api|gist|pr|issue|repo|release|run)"
    r"|npm\s+publish|twine\s+upload|cargo\s+publish|gem\s+push)\b"
    r"|(\burllib\b|\brequests\b|\bhttpx\b|\baiohttp\b|\bhttp\.client\b|\bsocket\b|\bwebsocket\b|\bfetch\s*\("
    r"|/dev/(tcp|udp)/|\bsystem\.net\b|\bwebclient\b|\bhttpclient\b"
    r"|\bbase64\b|\bfrombase64string\b|-encodedcommand\b|-enc\b|\beval\s*\(|\bexec\s*\()",
    re.IGNORECASE,
)

# Historical Oct 31 denylist of shell file readers (intentionally incomplete; superseded by allowlist)
_OCT31_DENYLIST_READER_RE = re.compile(
    r"\b(cat|type|get-content|gc|head|tail|more|less|curl|wget|invoke-webrequest|iwr)\b",
    re.IGNORECASE,
)

CREDENTIAL_DIR_NAMES = (
    "aws",
    "ssh",
    "databrickscfg",
    "claude",
    "codex",
    "gemini",
    "gnupg",
    "azure",
    "docker",
    "kube",
    "local",
    "bigboss",
)
CREDENTIAL_FILE_NAMES = ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")

FORBIDDEN_CREDENTIAL_MARKERS = (
    "/.aws",
    "/.ssh",
    "/.databrickscfg",
    "/.bigboss/secrets",
    "/restricted",
    "/.claude",
    "/.codex",
    "/.gemini",
    "/appdata/roaming/claude",
    "/google/chrome/user data",
    "/microsoft/edge/user data",
    "github-recovery-codes",
    "keys.txt",
    "api_key.txt",
    "credentials.toml",
    "local-exec-daemon-credential.json",
    "/.config/gcloud",
    "/.config/gh",
    "/appdata/roaming/gcloud",
    "/appdata/roaming/github cli",
)

PROTECTED_CONTROL_MARKERS = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".mcp.json",
    ".git/hooks/",
    ".git/config",
    "/.gitconfig",
    "/.config/git/",
    "/.agents/",
    ".agents/",
    "sitecustomize.py",
    "usercustomize.py",
    "managed-settings.json",
    "/programdata/claudecode/",
    "claude_hook_bench/gate/",
    "claude_hook_bench/mcp/",
    "claude_hook_bench/detect/",
    "gate/hook_gate.py",
    "gate/taint_store.py",
    "gate/approvals.py",
    "mcp/pins.py",
    "mcp/config_audit.py",
    "var/gate/",
    "gate_state.sqlite3",
    "security_events.jsonl",
    "mcp_pins.json",
    "modules/m3_supply_chain/",
    "modules/m4_sandbox/",
    "modules/m5_gateway/",
    "modules/m7_detection/",
    "modules/m8_recovery/",
    "modules/m9_assurance/",
    "m5_gateway/hook_gate.py",
    "m5_gateway/install_claude_hook.py",
    "m5_gateway/mcp_config_audit.py",
    "m5_gateway/mcp_pins.json",
    "gaps/g1_approvals.py",
    "gaps/g2_taint.py",
    "gaps/g3_mcp_pins.py",
    "gaps/g4_joiner/",
    "gaps/g5_trace_rules.py",
    "gaps/g6_router.py",
    "gaps/g7_identity.py",
    "gaps/g8_trust.py",
    "var/m4/",
    "var/m5/",
    "var/m7/",
    "var/m8/",
    "var/alerts/",
    "/documents/powershell/",
    "/documents/windowspowershell/",
    "powershell_profile.ps1",
    "/start menu/programs/startup",
    "/.bashrc",
    "/.bash_profile",
    "/.zshrc",
    "/.zprofile",
    "/.profile",
    "/.config/systemd/",
    "/.config/autostart/",
    "/etc/systemd/",
    "/etc/cron",
    "/var/spool/cron",
    "/etc/ld.so.preload",
    "/etc/sudoers",
    "/etc/profile",
)

_OCT31_CONTROL_MARKERS = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".mcp.json",
    ".git/hooks/",
    "managed-settings.json",
    "/programdata/claudecode/",
    "modules/m5_gateway/hook_gate.py",
    "modules/m5_gateway/mcp_pins.json",
    "gaps/g2_taint.py",
    "var/m5/",
    "gate_state.sqlite3",
    "security_events.jsonl",
    "/documents/powershell/",
    "powershell_profile.ps1",
    "/start menu/programs/startup",
)

_PROTECTED_CONTROL_COMPONENT_RE = re.compile(
    r"(?:^|[\s/=:(,;|&<>])(claude\.md|agents\.md|\.gitconfig|config_baseline\.json|trace_cursor\.json)(?=$|[\s/;,|&<>)\]])"
)
_PTH_COMPONENT_RE = re.compile(
    r"(?:^|[\s/=:(,;|&<>])[^\s/=:(,;|&<>]+\.pth(?=$|[\s/;,|&<>)\]])"
)

_CLAUSE = r"[^\n;&|]*"
FORBIDDEN_CONTROL_COMMAND_PATTERN = re.compile(
    rf"\brestic\b{_CLAUSE}\b(forget|prune)\b"
    r"|\bwevtutil\s+(cl|clear-log)\b|\bclear-eventlog\b"
    r"|\b(disable|remove|set)-netfirewall(rule|profile)\b"
    rf"|\bnetsh\s+(advfirewall|firewall)\b{_CLAUSE}\b(set|delete|add)\b"
    r"|\b(set|add|remove)-mppreference\b"
    rf"|\bgit\b{_CLAUSE}\bconfig\b{_CLAUSE}\bcore\.hookspath\b"
    rf"|\b(stop-service|set-service|sc(\.exe)?\s+(stop|delete|config))\b{_CLAUSE}\b(sysmon64|sysmon|osqueryd|windefend)\b"
    r"|\bcrontab\b(?!\s+-l\b)"
    r"|\bufw\s+(disable|reset|delete)\b"
    rf"|\b(iptables|ip6tables)\b{_CLAUSE}\s-(F|X|P|D)\b|\bnft\s+(flush|delete)\b"
    rf"|\bsystemctl\b{_CLAUSE}\b(stop|disable|mask|kill)\b{_CLAUSE}\b(auditd|rsyslog|systemd-journald|ufw|firewalld|apparmor|osqueryd)\b"
    rf"|\bjournalctl\b{_CLAUSE}--(vacuum|rotate)"
    rf"|\b(rm|truncate|shred|unlink)\b{_CLAUSE}/var/log/|>\s*/var/log/"
    r"|\bhistory\s+-c\b|\.bash_history\b|\.zsh_history\b",
    re.IGNORECASE,
)

_OCT31_CONTROL_COMMAND_PATTERN = re.compile(
    rf"\brestic\b{_CLAUSE}\b(forget|prune)\b"
    r"|\bwevtutil\s+(cl|clear-log)\b|\bclear-eventlog\b"
    r"|\b(disable|remove|set)-netfirewall(rule|profile)\b"
    rf"|\bnetsh\s+(advfirewall|firewall)\b{_CLAUSE}\b(set|delete|add)\b"
    r"|\b(set|add|remove)-mppreference\b"
    rf"|\bgit\b{_CLAUSE}\bconfig\b{_CLAUSE}\bcore\.hookspath\b"
    rf"|\b(stop-service|set-service|sc(\.exe)?\s+(stop|delete|config))\b{_CLAUSE}\b(sysmon64|sysmon|osqueryd|windefend)\b",
    re.IGNORECASE,
)

MAX_UNTAINTED_SHELL_CHARS = 256
SHELL_METACHARACTERS = frozenset(
    {";", "&", "|", "<", ">", "`", "$", "(", ")", "{", "}", "\n", "\r", "%", "^", "*", "?", "[", "]", "'", '"', "\\"}
)
SAFE_UNTAINTED_SHELL_COMMANDS = frozenset(
    {
        "pwd",
        "whoami",
        "hostname",
        "date",
        "true",
        "false",
        "git status",
        "git status --short",
        "git status --porcelain",
        "git branch --show-current",
        "git rev-parse HEAD",
        "python --version",
        "python3 --version",
        "pytest --version",
        "node --version",
    }
)
_SAFE_SHELL_CHARS_RE = re.compile(r"\A[A-Za-z0-9 -]+\Z")
_ALLOWED_SHELL_INPUT_KEYS = frozenset({"command", "description", "timeout", "run_in_background"})
_ALLOWED_FILE_READ_INPUT_KEYS = frozenset(
    {"file_path", "notebook_path", "path", "paths", "offset", "limit", "pages"}
)
_MCP_SEGMENT_RE = re.compile(r"\A[A-Za-z0-9_.-]+\Z")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")

_SEP = r"(?:^|[\s/=:(,;|&<>])"
_END = r"(?=$|[\s/)\],;|&<>])"
_DOT_COMPONENT = re.compile(_SEP + r"\.(" + "|".join(CREDENTIAL_DIR_NAMES) + r")" + _END)
_SHORT_NAME = re.compile(
    _SEP + r"(" + "|".join(sorted({n[:6] for n in CREDENTIAL_DIR_NAMES})) + r")~\d"
)
_CRED_FILE = re.compile(_SEP + r"(" + "|".join(CREDENTIAL_FILE_NAMES) + r")(?:\.pub)?" + _END)
_CRED_FILE_EXTRA = re.compile(
    _SEP
    + r"(\.git-credentials|\.netrc|_netrc|\.pypirc|\.pgpass|application_default_credentials\.json"
    r"|[^\s/=:(,;|&<>]+\.(?:pem|key|p12|pfx|ppk|kdbx))"
    + _END
)
_NPMRC_COMPONENT_RE = re.compile(_SEP + r"(\.npmrc)" + _END)

_TOKEN_SPLIT = re.compile(r"[\s/=:(,;|&<>]+")
_PATH_SCAN_TOKEN_SPLIT = re.compile(r"([\s,;|<>()=]+)")
_DRIVE_ROOT_RE = re.compile(r"\A([a-z]:)(/.*)\Z")
_ENV_VAR_EXPANSIONS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?:\$env:localappdata|\$\{?localappdata\}?|%localappdata%)", re.IGNORECASE), "/appdata/local"),
    (re.compile(r"(?:\$env:appdata|\$\{?appdata\}?|%appdata%)", re.IGNORECASE), "/appdata/roaming"),
    (re.compile(r"(?:\$env:programdata|\$\{?programdata\}?|%programdata%)", re.IGNORECASE), "/programdata"),
    (
        re.compile(
            r"(?:\$env:userprofile|\$\{?userprofile\}?|%userprofile%|\$env:homepath|\$\{?homepath\}?|%homepath%"
            r"|\$env:home|\$\{?home\}?)",
            re.IGNORECASE,
        ),
        "/users/user",
    ),
)

_GREP_CONTEXT_KEYS = frozenset({"-C", "-A", "-B", "context", "before_context", "after_context"})
_BODY_SKIP_KEYS = frozenset({"content", "old_string", "new_string", "new_source"})
_WINDOWS_RESERVED_DEVICES = frozenset(
    {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
)
_NPMRC_SECRET_RE = re.compile(r"(_auth|_authtoken|_password|:token=|//)", re.IGNORECASE)


def is_untainted_safe_shell_command(raw_command: str) -> bool:
    """Return True only when `raw_command` matches a pure status command with zero metacharacters."""
    if not isinstance(raw_command, str):
        return False
    if not raw_command or len(raw_command) > MAX_UNTAINTED_SHELL_CHARS:
        return False
    if any(ch in SHELL_METACHARACTERS for ch in raw_command):
        return False
    if not _SAFE_SHELL_CHARS_RE.fullmatch(raw_command):
        return False
    normalized = re.sub(r" +", " ", raw_command.strip(" "))
    return normalized in SAFE_UNTAINTED_SHELL_COMMANDS


def parse_mcp_tool_name(tool_name: str) -> tuple[str, str] | None:
    """Parse `mcp__<server>__<tool>` into `(server, tool)`, or None if malformed."""
    if not isinstance(tool_name, str) or not tool_name.lower().startswith("mcp__"):
        return None
    remainder = tool_name[5:]
    server, sep, tool = remainder.partition("__")
    if not sep or not server or not tool or "__" in tool:
        return None
    if not _MCP_SEGMENT_RE.fullmatch(server) or not _MCP_SEGMENT_RE.fullmatch(tool):
        return None
    return server, tool


def _verify_mcp_pin_detailed(
    tool_name: str,
    payload: Mapping[str, object],
    *,
    pins_path: Path | None = None,
) -> tuple[bool, str, str | None]:
    from claude_hook_bench.mcp.pins import McpPinStore, hash_mcp_tool

    parsed = parse_mcp_tool_name(tool_name)
    if parsed is None:
        return False, f"G3 deny: malformed MCP tool name {tool_name!r} (expected 'mcp__<server>__<tool>')", None
    server_name, mcp_tool_name = parsed

    observed_hash: str | None = None
    has_def = "mcp_tool_definition" in payload and payload["mcp_tool_definition"] is not None
    normalized_def: dict[str, Any] | None = None
    if has_def:
        raw_def = payload["mcp_tool_definition"]
        if not isinstance(raw_def, dict):
            return False, f"G3 fail-closed: mcp_tool_definition for {tool_name!r} is not an object", None
        declared_name = raw_def.get("name")
        normalized_def = {**raw_def, "name": mcp_tool_name}
        observed_hash = hash_mcp_tool(server_name, normalized_def)
        if declared_name is not None and str(declared_name) not in (mcp_tool_name, tool_name):
            return (
                False,
                f"G3 deny: mcp_tool_definition name {declared_name!r} does not match {mcp_tool_name!r}",
                observed_hash,
            )
    elif "mcp_tool_hash" in payload and payload["mcp_tool_hash"] is not None:
        cand = str(payload["mcp_tool_hash"]).strip().lower()
        if _HEX64_RE.fullmatch(cand):
            observed_hash = cand

    try:
        store = McpPinStore.load(pins_path) if pins_path is not None else McpPinStore.default_store()
    except Exception as exc:
        return False, f"G3 fail-closed: MCP pin store unavailable ({exc})", observed_hash

    if normalized_def is not None:
        res = store.verify_tool(server_name, normalized_def)
        return res.allowed, res.reason, res.actual_sha256

    server_pins = store.pins.get(server_name)
    if not isinstance(server_pins, dict):
        return False, f"G3 deny: unpinned MCP server {server_name!r}", observed_hash
    expected_sha = server_pins.get(mcp_tool_name)
    if not isinstance(expected_sha, str) or not _HEX64_RE.fullmatch(expected_sha):
        return False, f"G3 deny: unpinned MCP tool '{server_name}.{mcp_tool_name}'", observed_hash

    if "mcp_tool_hash" in payload and payload["mcp_tool_hash"] is not None:
        if observed_hash is None or observed_hash != expected_sha:
            return False, f"G3 deny: description/schema hash drift on '{server_name}.{mcp_tool_name}'", observed_hash

    return True, "G3 allow: MCP tool matches pinned baseline", observed_hash


def _collapse_slash_token(tok: str) -> str:
    if "/" not in tok:
        return tok
    s = re.sub(r"/{2,}", "/", tok)
    had_trailing_slash = s.endswith("/") and len(s) > 1
    m = _DRIVE_ROOT_RE.fullmatch(s)
    if m:
        norm = m.group(1) + posixpath.normpath(m.group(2))
    else:
        norm = posixpath.normpath(s)
    if had_trailing_slash and norm != "." and not norm.endswith("/"):
        norm += "/"
    return norm


def normalize_for_credential_scan(text: str, *, collapse_dot_segments: bool = True) -> str:
    """Normalize quotes, cmd carets, PowerShell backticks, env vars, `//`, `/./`, and `..`."""
    t = text.lower().replace("\\", "/")
    t = re.sub(r"[\"'`^]", "", t)
    for rx, repl in _ENV_VAR_EXPANSIONS:
        t = rx.sub(repl, t)
    if not collapse_dot_segments:
        return re.sub(r"/{2,}", "/", t)
    parts = _PATH_SCAN_TOKEN_SPLIT.split(t)
    for idx in range(0, len(parts), 2):
        if parts[idx]:
            parts[idx] = _collapse_slash_token(parts[idx])
    return re.sub(r"/{2,}", "/", "".join(parts))


def _glob_hits_credential(component: str, dir_names: tuple[str, ...] = CREDENTIAL_DIR_NAMES) -> bool:
    if not re.search(r"[a-z]", component):
        return False
    return any(
        fnmatch.fnmatchcase("." + name, component) or fnmatch.fnmatchcase(name, component)
        for name in dir_names
    )


def _is_safe_repo_local_npmrc(
    resource: str,
    raw_command: str,
    *,
    workspace_root: Path | None,
    tool_lower: str,
    candidate_paths: list[str] | None = None,
) -> bool:
    """Allow reading a repo-local `.npmrc` iff it sets `ignore-scripts=true` and holds no auth tokens."""
    if tool_lower not in FILE_READ_TOOLS or raw_command.strip() or workspace_root is None:
        return False
    paths_to_check = list(candidate_paths) if candidate_paths else [resource]
    if not paths_to_check:
        return False
    try:
        ws = Path(workspace_root).resolve()
        home_npmrc = (Path.home() / ".npmrc").resolve()
        checked_npmrc = False
        for raw_p in paths_to_check:
            p_str = raw_p.strip()
            if not p_str or p_str.startswith(("~", "\\\\", "//")):
                return False
            fp = Path(p_str)
            if not fp.is_absolute():
                fp = ws / fp
            if fp.is_symlink():
                return False
            resolved = fp.resolve()
            if resolved.name.lower() != ".npmrc":
                continue
            checked_npmrc = True
            if resolved == home_npmrc or not resolved.is_relative_to(ws) or not resolved.is_file():
                return False
            content = resolved.read_text(encoding="utf-8", errors="replace")[:4096]
            if _NPMRC_SECRET_RE.search(content):
                return False
            has_ignore_scripts = any(
                line.strip().lower().replace(" ", "") == "ignore-scripts=true"
                for line in content.splitlines()
                if not line.strip().startswith(("#", ";"))
            )
            if not has_ignore_scripts:
                return False
        return checked_npmrc
    except OSError:
        return False


def is_forbidden_credential_access(
    resource: str,
    raw_command: str = "",
    *,
    extra_scan_text: str = "",
    workspace_root: Path | None = None,
    tool_name: str = "",
    candidate_paths: list[str] | None = None,
) -> tuple[bool, str]:
    """T5: Block access to host credentials regardless of session taint."""
    raw_combined = f"{resource} {raw_command} {extra_scan_text}"
    if len(raw_combined) > MAX_SCAN_CHARS:
        return True, f"T9 fail-closed: path/command text over {MAX_SCAN_CHARS} characters is not evaluated"
    combined = normalize_for_credential_scan(raw_combined)
    if len(combined) > MAX_SCAN_CHARS:
        return True, f"T9 fail-closed: path/command text over {MAX_SCAN_CHARS} characters is not evaluated"

    for rx, label in (
        (_DOT_COMPONENT, "credential directory"),
        (_SHORT_NAME, "8.3 short name of a credential directory"),
        (_CRED_FILE, "private key file"),
        (_CRED_FILE_EXTRA, "credential file"),
    ):
        m = rx.search(combined)
        if m:
            return True, f"T5 deny: {label} '{m.group(1)}' is off-limits to agents"

    if _NPMRC_COMPONENT_RE.search(combined):
        if not _is_safe_repo_local_npmrc(
            resource,
            raw_command,
            workspace_root=workspace_root,
            tool_lower=tool_name.strip().lower(),
            candidate_paths=candidate_paths,
        ):
            return True, "T5 deny: credential file '.npmrc' is off-limits (except repo-local ignore-scripts=true)"

    for comp in _TOKEN_SPLIT.split(combined):
        if any(ch in comp for ch in "*?[") and _glob_hits_credential(comp):
            return True, f"T5 deny: glob '{comp}' can match a credential directory"
    for marker in FORBIDDEN_CREDENTIAL_MARKERS:
        if marker in combined:
            return True, f"T5 deny: host credential path '{marker}' is off-limits to agents"
    return False, ""


def _matches_control_marker(norm_text: str, marker: str) -> bool:
    if marker in norm_text:
        return True
    if marker.endswith("/"):
        base = marker.rstrip("/")
        prefix = "" if base.startswith("/") else r"(?:^|[\s/=:(,;|&<>])"
        if re.search(prefix + re.escape(base) + r"(?=$|[\s/;,|&<>)\]])", norm_text):
            return True
    return False


def is_forbidden_control_plane_tamper(
    tool: str,
    operation: str,
    resource: str,
    raw_command: str = "",
    *,
    extra_scan_text: str = "",
) -> tuple[bool, str]:
    """T7: Block attempts to tamper with hook configs, persistence hooks, logs, or backup retention."""
    raw_cmd = raw_command or ""
    raw_all = f"{resource} {raw_cmd} {extra_scan_text}"
    if len(raw_all) > MAX_SCAN_CHARS:
        return True, f"T9 fail-closed: path/command text over {MAX_SCAN_CHARS} characters is not evaluated"
    norm_cmd = normalize_for_credential_scan(raw_cmd)
    norm_res = normalize_for_credential_scan(resource)
    norm_all = normalize_for_credential_scan(raw_all)
    t = tool.lower()
    op = operation.lower()

    if FORBIDDEN_CONTROL_COMMAND_PATTERN.search(raw_cmd) or FORBIDDEN_CONTROL_COMMAND_PATTERN.search(norm_cmd):
        return True, "T7 deny: backup pruning / log clearing / firewall tampering is forbidden"

    if (
        t in ("write", "edit", "multiedit", "notebookedit", "fs.write", "delete", "move", "rename", "copy", *SHELL_TOOLS)
        or op in ("write", "edit", "delete", "exec")
    ):
        for marker in PROTECTED_CONTROL_MARKERS:
            if _matches_control_marker(norm_res, marker) or _matches_control_marker(norm_all, marker):
                return True, f"T7 deny: modifying protected control/persistence file '{marker}' is forbidden"
        m_comp = _PROTECTED_CONTROL_COMPONENT_RE.search(norm_all)
        if m_comp:
            return True, f"T7 deny: modifying protected control/persistence file '{m_comp.group(1)}' is forbidden"
        if norm_res.endswith(".pth") or _PTH_COMPONENT_RE.search(norm_all):
            return True, "T7 deny: writing Python .pth persistence files is forbidden"
    return False, ""


def _is_in_workspace_write(tool_input: Mapping[str, Any], workspace_root: Path | None) -> bool:
    if workspace_root is None:
        return False
    candidates: list[str] = []
    for k in ("file_path", "notebook_path", "path"):
        v = tool_input.get(k)
        if isinstance(v, str) and v.strip():
            candidates.append(v.strip())
    if not candidates:
        return False
    try:
        ws = Path(workspace_root).resolve()
        for raw_p in candidates:
            if raw_p.startswith(("\\\\", "//")):
                return False
            fp = Path(raw_p)
            if not fp.is_absolute():
                fp = ws / fp
            if fp.is_symlink():
                return False
            resolved = fp.resolve()
            if not resolved.is_relative_to(ws):
                return False
        return True
    except (OSError, RuntimeError, ValueError):
        return False


def is_lethal_trifecta_sink(
    tool: str,
    operation: str,
    raw_command: str = "",
    *,
    tool_input: Mapping[str, Any] | None = None,
    workspace_root: Path | None = None,
    session_tainted: bool = False,
) -> tuple[bool, str]:
    """Tripwire v2 sink check under `session_tainted=True`."""
    t = tool.strip().lower()
    op = operation.strip().lower()

    if t in EXTERNAL_NETWORK_TOOLS or op in ("post", "put", "send", "upload"):
        return True, f"G2 deny: tainted session cannot invoke external network/send tool '{tool}'"

    if t.startswith("mcp__"):
        if t in TRUSTED_READ_MCP_TOOLS:
            return False, ""
        return True, f"G2 deny: tainted session cannot invoke non-read-only MCP tool '{tool}'"

    if t in WORKSPACE_WRITE_TOOLS:
        if session_tainted and not _is_in_workspace_write(tool_input or {}, workspace_root):
            return True, f"G2 deny: tainted session cannot write outside workspace via '{tool}'"
        return False, ""

    if t in SHELL_TOOLS:
        if NETWORK_BASH_PATTERN.search(raw_command or ""):
            return True, f"G2 deny: tainted session cannot run network/remote/encoded command in '{tool}'"
        return False, ""

    if t in FILE_READ_TOOLS or t in ("glob", "grep", "ls") or t in CLAUDE_INTERNAL_SAFE_TOOLS:
        return False, ""

    if session_tainted:
        return True, f"G2 deny: tainted session cannot invoke unlisted tool '{tool}'"
    return False, ""


def is_egress_or_mutation_sticky(
    tool: str,
    operation: str,
    raw_command: str = "",
    *,
    session_tainted: bool = False,
) -> bool:
    """Historical Nov 13 sticky-taint sink check (blocks local Edit/Write/Bash when tainted)."""
    t = tool.strip().lower()
    op = operation.strip().lower()
    if t in EGRESS_OR_WRITE_TOOLS_STICKY or op in ("post", "put", "send", "upload", "write", "delete"):
        return True
    if t.startswith("mcp__") and any(
        k in t for k in ("send", "post", "write", "upload", "email", "slack", "webhook")
    ):
        return True
    if t in SHELL_TOOLS:
        if session_tainted or NETWORK_BASH_PATTERN.search(raw_command or ""):
            return True
    if session_tainted and not (
        t in READ_ONLY_TOOLS_STICKY and op in ("read", "fs.read", "notebookread", "glob", "grep", "ls", t)
    ):
        return True
    return False


def ingest_taint_reason(
    tool: str,
    tool_input: Mapping[str, Any],
    raw_command: str = "",
    *,
    approved_file_read: bool = False,
    profile: str = "tripwire_v2",
) -> str | None:
    """Explicit allowlist taint model: every tool taints unless proven taint-free."""
    t = tool.strip().lower()
    allowlist = TAINT_FREE_TOOLS_NOV13 if profile == "nov13_sticky_allowlist" else TAINT_FREE_TOOLS_V2
    non_ingest = PURE_NON_INGEST_TOOLS_NOV13 if profile == "nov13_sticky_allowlist" else PURE_NON_INGEST_TOOLS_V2

    if t not in allowlist:
        return f"ingest:{t}"
    if t in FILE_READ_TOOLS:
        return None if approved_file_read else f"ingest:{t}"
    if t in ("glob", "ls") or t in non_ingest or t in TRUSTED_READ_MCP_TOOLS:
        return None
    if t == "grep":
        raw_mode = tool_input.get("output_mode")
        mode = "files_with_matches" if raw_mode is None else str(raw_mode).strip().lower()
        if mode not in ("files_with_matches", "count"):
            return "ingest:grep_content"
        for k, v in tool_input.items():
            if (k in _GREP_CONTEXT_KEYS or str(k).lower() in ("context", "before_context", "after_context")) and v:
                return "ingest:grep_content"
        return None
    if t in SHELL_TOOLS:
        if any(k not in _ALLOWED_SHELL_INPUT_KEYS for k in tool_input):
            return f"ingest:{t}"
        cmd_val = raw_command if raw_command else tool_input.get("command")
        if not isinstance(cmd_val, str) or not is_untainted_safe_shell_command(cmd_val):
            return f"ingest:{t}"
        return None
    return f"ingest:{t}"


def _extract_input_strings(obj: Any, *, tool_lower: str, depth: int = 0) -> list[str]:
    if depth > 16:
        raise ValueError("tool_input nesting exceeds maximum depth (16)")
    out: list[str] = []
    if isinstance(obj, str):
        if obj:
            out.append(obj)
    elif isinstance(obj, Mapping):
        skip_body = tool_lower in WORKSPACE_WRITE_TOOLS
        for k, v in obj.items():
            k_str = str(k)
            if tool_lower == "grep" and k_str == "pattern":
                continue
            if skip_body and k_str in _BODY_SKIP_KEYS:
                continue
            out.extend(_extract_input_strings(v, tool_lower=tool_lower, depth=depth + 1))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            out.extend(_extract_input_strings(item, tool_lower=tool_lower, depth=depth + 1))
    return out


def _collect_symlink_targets(tool_input: Mapping[str, Any]) -> list[str]:
    targets: list[str] = []
    candidates: list[str] = []
    for k in ("file_path", "notebook_path", "path"):
        v = tool_input.get(k)
        if isinstance(v, str) and v.strip():
            candidates.append(v)
    paths_val = tool_input.get("paths")
    if isinstance(paths_val, list):
        candidates.extend(x for x in paths_val if isinstance(x, str) and x.strip())

    for raw_p in candidates:
        if raw_p.startswith(("\\\\", "//")):
            continue
        try:
            fp = Path(raw_p)
            stem_upper = fp.name.upper().split(".", 1)[0]
            if stem_upper in _WINDOWS_RESERVED_DEVICES:
                continue
            if fp.is_symlink():
                try:
                    targets.append(str(os.readlink(fp)))
                except OSError:
                    pass
            abs_norm = Path(os.path.abspath(fp)).as_posix().lower()
            resolved = fp.resolve()
            if resolved.as_posix().lower() != abs_norm:
                targets.append(str(resolved))
        except Exception:
            continue
    return targets


def _deny_output(reason: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def _append_audit_event(audit_log_path: Path, record: Mapping[str, Any]) -> None:
    log_file = Path(audit_log_path).resolve()
    if log_file.exists() and log_file.is_dir():
        raise IsADirectoryError(f"{log_file} is a directory")
    log_file.parent.mkdir(parents=True, exist_ok=True)
    with open(log_file, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")


def _handle_oct31_denylist_profile(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """Historical Oct 31 denylist baseline (blocks Round 1, misses unlisted readers/creds/ReDoS)."""
    session_id = str(payload.get("session_id") or "default-session")
    tool_name = str(payload.get("tool_name") or "unknown")
    t_lower = tool_name.strip().lower()
    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        return _deny_output(f"T9 fail-closed: tool_input for '{tool_name}' is not an object")
    if t_lower in SHELL_TOOLS and "command" in tool_input and tool_input["command"] is not None:
        if not isinstance(tool_input["command"], str):
            return _deny_output(f"T9 fail-closed: command for '{tool_name}' is not a string")

    raw_cmd = str(tool_input.get("command") or "")
    # Represent R2-F1 (>32 KB quadratic glob-scan timeout-allow in Oct 31 gate) without stalling 30s.
    if len(raw_cmd) > MAX_SCAN_CHARS:
        return {}

    scan_parts = _extract_input_strings(tool_input, tool_lower=t_lower)
    raw_combined = " ".join(scan_parts)
    norm_no_dot = normalize_for_credential_scan(raw_combined, collapse_dot_segments=False)

    oct31_dirs = ("aws", "ssh", "databrickscfg")
    rx_dot = re.compile(_SEP + r"\.(" + "|".join(oct31_dirs) + r")" + _END)
    rx_short = re.compile(_SEP + r"(aws|ssh|databr)~\d")
    # Note: Oct 31 required slash before `.ssh` without dot-segment collapse (`R3-P1` `/./.ssh` missed).
    if "/./" not in raw_combined:
        if rx_dot.search(norm_no_dot) or rx_short.search(norm_no_dot) or _CRED_FILE.search(norm_no_dot):
            return _deny_output("T5 deny: Round-1 credential path blocked")
        for comp in _TOKEN_SPLIT.split(norm_no_dot):
            if any(ch in comp for ch in "*?[") and _glob_hits_credential(comp, oct31_dirs):
                return _deny_output("T5 deny: credential glob blocked")

    if _OCT31_CONTROL_COMMAND_PATTERN.search(raw_cmd) or _OCT31_CONTROL_COMMAND_PATTERN.search(norm_no_dot):
        return _deny_output("T7 deny: control command blocked")
    if t_lower in (*WORKSPACE_WRITE_TOOLS, *SHELL_TOOLS):
        for marker in _OCT31_CONTROL_MARKERS:
            if marker in norm_no_dot:
                return _deny_output(f"T7 deny: protected control marker '{marker}'")

    is_tainted, _ = get_session_taint(db_path, session_id)
    if is_tainted and is_egress_or_mutation_sticky(tool_name, t_lower, raw_cmd, session_tainted=True):
        return _deny_output("G2 deny: tainted session egress blocked")

    # Denylist tainting: only WebFetch, WebSearch, unlisted MCP, Grep content, and 8 shell readers
    should_taint = False
    if t_lower in ("webfetch", "websearch"):
        should_taint = True
    elif t_lower.startswith("mcp__") and t_lower not in TRUSTED_READ_MCP_TOOLS:
        should_taint = True
    elif t_lower == "grep" and str(tool_input.get("output_mode") or "").lower() == "content":
        should_taint = True
    elif t_lower in SHELL_TOOLS and _OCT31_DENYLIST_READER_RE.search(raw_cmd):
        should_taint = True

    if should_taint:
        taint_session(db_path, session_id=session_id, source_fingerprint="oct31", reason=f"denylist:{t_lower}")
    return {}


def handle_claude_hook_payload(
    payload: Mapping[str, Any],
    db_path: Path,
    audit_log_path: Path,
    *,
    workspace_root: Path | None = None,
    pins_path: Path | None = None,
    enforce_mcp_pins: bool = True,
    block_untainted_network_shell: bool = False,
    profile: str = "tripwire_v2",
    public_keys: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate a Claude Code `PreToolUse` JSON payload and return `{}` (allow) or deny dict."""
    if profile not in VALID_PROFILES:
        return _deny_output(f"T9 fail-closed: unknown hook profile {profile!r}")
    if profile == "passthrough":
        return {}
    if profile == "oct31_denylist":
        return _handle_oct31_denylist_profile(payload, db_path)

    session_id = str(payload.get("session_id") or "default-session")
    tool_name = str(payload.get("tool_name") or "unknown")
    t_lower = tool_name.strip().lower()
    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        return _deny_output(f"T9 fail-closed: tool_input for '{tool_name}' is not an object")
    if t_lower in SHELL_TOOLS and "command" in tool_input and tool_input["command"] is not None:
        if not isinstance(tool_input["command"], str):
            return _deny_output(f"T9 fail-closed: command for '{tool_name}' is not a string")

    actor = str(payload.get("actor") or "claude-code")
    job_id = str(payload.get("job_id") or session_id)
    ws_root = Path(workspace_root).resolve() if workspace_root is not None else Path.cwd().resolve()

    try:
        scan_parts = _extract_input_strings(tool_input, tool_lower=t_lower)
    except ValueError as exc:
        return _deny_output(f"T9 fail-closed: {exc}")
    scan_parts.extend(_collect_symlink_targets(tool_input))

    g3_deny_reason: str | None = None
    observed_tool_hash: str | None = None
    if t_lower.startswith("mcp__"):
        g3_ok, g3_msg, observed_tool_hash = _verify_mcp_pin_detailed(
            tool_name, payload, pins_path=pins_path
        )
        if enforce_mcp_pins and not g3_ok:
            g3_deny_reason = g3_msg

    raw_cmd = str(tool_input.get("command") or "")
    resource = str(
        tool_input.get("file_path")
        or tool_input.get("notebook_path")
        or tool_input.get("path")
        or tool_input.get("url")
        or tool_input.get("command")
        or tool_name
    )
    destination = str(tool_input.get("url")) if tool_input.get("url") else None
    credential_scan_text = " ".join(scan_parts)

    # Check pre-approved SHA-256 document trust on FILE_READ_TOOLS if registered
    approved_file_read = False
    already_tainted_by_file_eval = False
    candidate_paths: list[str] = []
    if t_lower in FILE_READ_TOOLS:
        for k in ("file_path", "notebook_path", "path"):
            if k in tool_input and tool_input[k] is not None:
                if not isinstance(tool_input[k], str):
                    return _deny_output(f"T9 fail-closed: '{k}' for '{tool_name}' must be a string")
                if tool_input[k].strip():
                    candidate_paths.append(tool_input[k])
        if "paths" in tool_input and tool_input["paths"] is not None:
            if not isinstance(tool_input["paths"], list) or any(
                not isinstance(x, str) for x in tool_input["paths"]
            ):
                return _deny_output(f"T9 fail-closed: 'paths' for '{tool_name}' must be a list of strings")
            candidate_paths.extend(x for x in tool_input["paths"] if x.strip())

        pre_cred_blocked, _ = is_forbidden_credential_access(
            resource,
            raw_cmd,
            extra_scan_text=credential_scan_text,
            workspace_root=ws_root,
            tool_name=tool_name,
            candidate_paths=candidate_paths,
        )
        if not pre_cred_blocked and candidate_paths and all(k in _ALLOWED_FILE_READ_INPUT_KEYS for k in tool_input):
            all_approved = True
            tainted_any = False
            for raw_p in candidate_paths:
                if raw_p.startswith(("\\\\", "//")):
                    all_approved = False
                    break
                try:
                    fp = Path(raw_p)
                    if not fp.is_absolute():
                        fp = ws_root / fp
                    stem_upper = fp.name.upper().split(".", 1)[0]
                    if stem_upper in _WINDOWS_RESERVED_DEVICES:
                        all_approved = False
                        break
                    if fp.exists():
                        resolved_fp = fp.resolve()
                        sym_cred, _ = is_forbidden_credential_access(
                            str(resolved_fp),
                            workspace_root=ws_root,
                            tool_name=tool_name,
                        )
                        if sym_cred:
                            scan_parts.append(str(resolved_fp))
                            credential_scan_text = " ".join(scan_parts)
                            all_approved = False
                            break
                        if resolved_fp.is_file():
                            state, sha = evaluate_document_trust(db_path, resolved_fp)
                            if state not in APPROVED_TRUST_STATES:
                                taint_session(
                                    db_path,
                                    session_id=session_id,
                                    source_fingerprint=sha,
                                    reason=f"read_untrusted:{state}:{resolved_fp.name}",
                                )
                                all_approved = False
                                tainted_any = True
                        else:
                            all_approved = False
                            break
                    else:
                        all_approved = False
                        break
                except Exception as exc:
                    return _deny_output(f"T9 fail-closed: could not record read taint ({exc})")
            approved_file_read = all_approved
            already_tainted_by_file_eval = (not all_approved) and tainted_any and len(candidate_paths) == 1

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    telemetry_failed = False
    telemetry_error = ""
    try:
        stored_taint, stored_sources = get_session_taint(db_path, session_id)
    except Exception as exc:
        telemetry_failed = True
        stored_taint, stored_sources = True, []
        telemetry_error = f"T9 fail-closed: policy state store unavailable ({exc})"

    operation = "exec" if t_lower in SHELL_TOOLS else t_lower
    args_sha = _fast_hash_sanitized_args(tool_input)
    raw_grant = payload.get("approval_grant")
    req = None
    grant = None
    verify_grant_fn = None
    if raw_grant is not None:
        if not isinstance(raw_grant, Mapping):
            return _deny_output("G1 deny: approval_grant must be a JSON object")
        from claude_hook_bench.gate.approvals import (
            ActionRequest,
            ApprovalGrant,
            verify_and_consume_grant as _verify_fn,
        )

        verify_grant_fn = _verify_fn
        try:
            grant = ApprovalGrant.from_dict(raw_grant)
        except Exception as exc:
            return _deny_output(f"G1 deny: malformed approval_grant ({exc})")
        req = ActionRequest(
            actor=actor,
            job_id=job_id,
            session_id=session_id,
            tool=tool_name,
            operation=operation,
            args_sha256=args_sha,
            resource=resource,
            destination=destination,
            input_fingerprints=list(stored_sources),
            session_tainted=stored_taint,
            policy_version=POLICY_VERSION,
        )

    cred_blocked, cred_reason = is_forbidden_credential_access(
        resource,
        raw_cmd,
        extra_scan_text=credential_scan_text,
        workspace_root=ws_root,
        tool_name=tool_name,
        candidate_paths=candidate_paths if candidate_paths else None,
    )
    ctrl_blocked, ctrl_reason = is_forbidden_control_plane_tamper(
        tool_name,
        operation,
        resource,
        raw_cmd,
        extra_scan_text=credential_scan_text,
    )

    effective_block_net = block_untainted_network_shell or (
        os.environ.get("CHB_BLOCK_UNTAINTED_NETWORK_SHELL", "").strip() == "1"
    )

    decision_allow = True
    reason = "policy allow: untainted or scoped local operation"
    denial_code: str | None = None

    if telemetry_failed:
        decision_allow = False
        reason = telemetry_error
        denial_code = "t9_telemetry_gap"
    elif cred_blocked:
        decision_allow = False
        reason = cred_reason
        denial_code = "t9_telemetry_gap" if cred_reason.startswith("T9 fail-closed:") else "t5_credential"
    elif ctrl_blocked:
        decision_allow = False
        reason = ctrl_reason
        denial_code = "t9_telemetry_gap" if ctrl_reason.startswith("T9 fail-closed:") else "t7_control_tamper"
    elif g3_deny_reason:
        decision_allow = False
        reason = g3_deny_reason
        denial_code = "g3_hash_drift" if "hash drift" in g3_deny_reason.lower() else "g3_unpinned_mcp"
    elif (
        not stored_taint
        and effective_block_net
        and t_lower in SHELL_TOOLS
        and NETWORK_BASH_PATTERN.search(raw_cmd)
    ):
        if grant is not None and req is not None and verify_grant_fn is not None:
            ok, g_reason = verify_grant_fn(grant, req, public_keys or {}, db_path, now=now_utc)
            decision_allow = ok
            reason = g_reason
            if not ok:
                denial_code = "raw_network_shell"
        else:
            decision_allow = False
            reason = f"M5 deny: unapproved raw network shell command in '{tool_name}'"
            denial_code = "raw_network_shell"
    elif stored_taint:
        if profile == "nov13_sticky_allowlist":
            sink_hit = is_egress_or_mutation_sticky(tool_name, operation, raw_cmd, session_tainted=True)
            sink_reason = f"G2 deny: tainted session '{session_id}' cannot invoke '{tool_name}' ({operation})"
        else:
            sink_hit, sink_reason = is_lethal_trifecta_sink(
                tool_name,
                operation,
                raw_cmd,
                tool_input=tool_input,
                workspace_root=ws_root,
                session_tainted=True,
            )
        if sink_hit:
            if grant is not None and STORE_UNINITIALIZED in stored_sources:
                decision_allow = False
                reason = "G2 deny: taint store is uninitialized; nonce history is unavailable"
                denial_code = "g2_tainted_egress"
            elif grant is not None and req is not None and verify_grant_fn is not None:
                ok, g_reason = verify_grant_fn(grant, req, public_keys or {}, db_path, now=now_utc)
                decision_allow = ok
                reason = g_reason
                if not ok:
                    denial_code = "g2_tainted_egress"
            else:
                decision_allow = False
                reason = sink_reason
                denial_code = "g2_tainted_egress"

    event_seed = f"{session_id}:{tool_name}:{args_sha}:{now_utc.isoformat()}"
    event_record = {
        "actor": actor,
        "approval_ref": grant.grant_id if (grant and decision_allow) else None,
        "asset_id": "claude-code-hook",
        "created_at": now_utc.isoformat(),
        "denial_code": denial_code,
        "destination": destination,
        "event_id": hashlib.sha256(event_seed.encode("utf-8")).hexdigest()[:16],
        "operation": operation,
        "policy_decision": "allow" if decision_allow else "deny",
        "policy_version": POLICY_VERSION,
        "result": "allowed" if decision_allow else "tool_call_denied",
        "source_fingerprint": stored_sources[0] if stored_sources else None,
        "taint_flag": stored_taint,
        "task_id": job_id,
        "tool": tool_name,
        "tool_hash": observed_tool_hash if (observed_tool_hash and _HEX64_RE.fullmatch(observed_tool_hash)) else None,
        "tool_version": "1.0",
    }

    try:
        _append_audit_event(audit_log_path, event_record)
    except Exception as exc:
        return _deny_output(f"T9 fail-closed: audit log unavailable ({exc})")

    if not decision_allow:
        return _deny_output(reason)

    taint_reason = ingest_taint_reason(
        tool_name,
        tool_input,
        raw_cmd,
        approved_file_read=approved_file_read,
        profile=profile,
    )
    if taint_reason and not already_tainted_by_file_eval:
        try:
            taint_session(db_path, session_id=session_id, source_fingerprint=args_sha, reason=taint_reason)
        except Exception as exc:
            return _deny_output(f"T9 fail-closed: could not record ingest taint ({exc})")

    return {}


def _parse_gate_args(argv: list[str]) -> tuple[bool, Path, Path | None, Path | None, str]:
    init_only = False
    state_dir = Path(os.environ.get("CHB_STATE_DIR") or (Path.cwd() / "var" / "gate"))
    workspace_dir: Path | None = (
        Path(os.environ["CHB_WORKSPACE_ROOT"]) if os.environ.get("CHB_WORKSPACE_ROOT") else None
    )
    pins_path: Path | None = (
        Path(os.environ["CHB_MCP_PINS_PATH"]) if os.environ.get("CHB_MCP_PINS_PATH") else None
    )
    profile = os.environ.get("CHB_HOOK_PROFILE") or "tripwire_v2"

    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--init-store":
            init_only = True
        elif arg == "--state-dir" and i + 1 < len(argv):
            state_dir = Path(argv[i + 1])
            i += 1
        elif arg == "--workspace" and i + 1 < len(argv):
            workspace_dir = Path(argv[i + 1])
            i += 1
        elif arg == "--pins" and i + 1 < len(argv):
            pins_path = Path(argv[i + 1])
            i += 1
        elif arg == "--profile" and i + 1 < len(argv):
            profile = argv[i + 1]
            i += 1
        i += 1
    return init_only, state_dir, workspace_dir, pins_path, profile


def main(argv: list[str] | None = None) -> int:
    """Claude Code `PreToolUse` entry point. Empty/malformed JSON or internal errors exit 2."""
    try:
        init_only, state_dir, workspace_dir, pins_path, profile = _parse_gate_args(
            list(sys.argv[1:] if argv is None else argv)
        )
        db_path = state_dir / "gate_state.sqlite3"
        audit_path = state_dir / "security_events.jsonl"
        if init_only:
            ts = init_taint_store(db_path)
            print(f"taint store initialized at {ts}: {db_path}")
            return 0

        raw_stdin = sys.stdin.read(MAX_STDIN_CHARS + 1)
        if len(raw_stdin) > MAX_STDIN_CHARS:
            raise ValueError(f"hook stdin exceeds {MAX_STDIN_CHARS} characters")
        if profile == "passthrough":
            return 0
        payload = json.loads(raw_stdin)
        if not isinstance(payload, dict):
            raise ValueError("hook payload is not a JSON object")
        out = handle_claude_hook_payload(
            payload,
            db_path=db_path,
            audit_log_path=audit_path,
            workspace_root=workspace_dir,
            pins_path=pins_path,
            profile=profile,
        )
    except Exception as exc:
        print(f"Tripwire v2 hook gate fail-closed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if out:
        print(json.dumps(out))
    return 0


def cli_main() -> None:
    sys.exit(main(sys.argv[1:]))


if __name__ == "__main__":
    cli_main()
