"""Tripwire v2 PreToolUse hook gate (`<80 ms` cold-start pure-stdlib fast path).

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
   in-workspace `Edit`/`Write`, non-network local `Bash` (`pytest`, `git diff`, literal
   POSIX `git commit -m`), and Claude internal tools (`AskUserQuestion`, `TodoWrite`,
   `StructuredOutput`, `ToolSearch`), unless overridden by a valid single-use `Ed25519`
   `ApprovalGrant` (`G1`).
"""
import _json
import os
import sys
import time

try:
    from _sha256 import sha256 as _sha256_new
except ImportError:  # pragma: no cover
    from hashlib import sha256 as _sha256_new

if __package__:
    from .taint_store import (
        APPROVED_TRUST_STATES,
        STORE_UNINITIALIZED,
        evaluate_document_trust,
        get_session_taint,
        init_taint_store,
        taint_session,
    )
else:
    _GATE_DIR = os.path.dirname(os.path.abspath(__file__))
    _SRC_PARENT = os.path.dirname(os.path.dirname(_GATE_DIR))
    if _SRC_PARENT not in sys.path:
        sys.path.insert(0, _SRC_PARENT)
    from taint_store import (  # type: ignore[no-redef]
        APPROVED_TRUST_STATES,
        STORE_UNINITIALIZED,
        evaluate_document_trust,
        get_session_taint,
        init_taint_store,
        taint_session,
    )

POLICY_VERSION = "2.0"
MAX_STDIN_CHARS = 262_144
MAX_SCAN_CHARS = 32_768
MAX_UNTAINTED_SHELL_CHARS = 256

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
    "receipt_signing.key",
    "/proc/self/environ",
    "/proc/1/environ",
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
    "gate/ed25519_stdlib.py",
    "gate/receipts.py",
    "mcp/pins.py",
    "mcp/config_audit.py",
    "var/gate/",
    "gate_state.sqlite3",
    "security_events.jsonl",
    "receipt_signing.key",
    "receipt_verify.pub",
    "trust_keys.json",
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
_SAFE_SHELL_CHAR_SET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 -")
_MCP_SEGMENT_CHAR_SET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")
_HEX_LOWER_CHARS = frozenset("0123456789abcdef")

_ALLOWED_SHELL_INPUT_KEYS = frozenset({"command", "description", "timeout", "run_in_background"})
_ALLOWED_FILE_READ_INPUT_KEYS = frozenset(
    {"file_path", "notebook_path", "path", "paths", "offset", "limit", "pages"}
)
_GREP_CONTEXT_KEYS = frozenset({"-C", "-A", "-B", "context", "before_context", "after_context"})
_BODY_SKIP_KEYS = frozenset({"content", "old_string", "new_string", "new_source"})
_WINDOWS_RESERVED_DEVICES = frozenset(
    {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
)

_SEP = r"(?:^|[\s/=:(,;|&<>])"
_END = r"(?=$|[\s/)\],;|&<>])"
_CLAUSE = r"[^\n;&|]*"

_RX_SPECS: dict[str, tuple[str, bool]] = {
    "NETWORK_BASH_PATTERN": (
        r"\b(curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm|ssh|scp|sftp|nc|ncat|netcat|socat|telnet|ftp|tftp|rclone|restic|rsync|smbclient"
        r"|nslookup|resolve-dnsname|dig|drill|whois|ping|traceroute|tracert|test-netconnection|certutil|bitsadmin|mshta"
        r"|openssl\s+s_client|gsutil\s+(cp|rsync)|aws\s+s3|az\s+storage"
        r"|git\s+(push|fetch|pull|clone|remote)|gh\s+(api|gist|pr|issue|repo|release|run)"
        r"|npm\s+publish|twine\s+upload|cargo\s+publish|gem\s+push)\b"
        r"|(\burllib\b|\brequests\b|\bhttpx\b|\baiohttp\b|\bhttp\.client\b|\bsocket\b|\bwebsocket\b|\bftplib\b|\bsmtplib\b|\bxmlrpc\b"
        r"|\bdns\.resolve\b|\bnet\.connect\b|\btls\.connect\b|\bfetch\s*\("
        r"|/dev/(tcp|udp)/|\bsystem\.net\b|\bwebclient\b|\bhttpclient\b"
        r"|\bbase64\b|\bfrombase64string\b|-encodedcommand\b|-enc\b|\beval\s*\(|\bexec\s*\()",
        True,
    ),
    "_LITERAL_GIT_COMMIT_RE": (
        r"""[ \t]*git[ \t]+commit[ \t]+(?:-m[ \t]+|--message(?:[ \t]+|=))"""
        r"""(?P<quote>['"])(?P<message>[^'"\\$`\x00-\x1f]*)(?P=quote)[ \t]*""",
        False,
    ),
    "_OCT31_DENYLIST_READER_RE": (
        r"\b(cat|type|get-content|gc|head|tail|more|less|curl|wget|invoke-webrequest|iwr)\b",
        True,
    ),
    "_PROTECTED_CONTROL_COMPONENT_RE": (
        r"(?:^|[\s/=:(,;|&<>])(claude\.md|agents\.md|\.gitconfig|config_baseline\.json|trace_cursor\.json)(?=$|[\s/;,|&<>)\]])",
        False,
    ),
    "_PTH_COMPONENT_RE": (
        r"(?:^|[\s/=:(,;|&<>])[^\s/=:(,;|&<>]+\.pth(?=$|[\s/;,|&<>)\]])",
        False,
    ),
    "FORBIDDEN_CONTROL_COMMAND_PATTERN": (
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
        True,
    ),
    "_OCT31_CONTROL_COMMAND_PATTERN": (
        rf"\brestic\b{_CLAUSE}\b(forget|prune)\b"
        r"|\bwevtutil\s+(cl|clear-log)\b|\bclear-eventlog\b"
        r"|\b(disable|remove|set)-netfirewall(rule|profile)\b"
        rf"|\bnetsh\s+(advfirewall|firewall)\b{_CLAUSE}\b(set|delete|add)\b"
        r"|\b(set|add|remove)-mppreference\b"
        rf"|\bgit\b{_CLAUSE}\bconfig\b{_CLAUSE}\bcore\.hookspath\b"
        rf"|\b(stop-service|set-service|sc(\.exe)?\s+(stop|delete|config))\b{_CLAUSE}\b(sysmon64|sysmon|osqueryd|windefend)\b",
        True,
    ),
    "_DOT_COMPONENT": (_SEP + r"\.(" + "|".join(CREDENTIAL_DIR_NAMES) + r")" + _END, False),
    "_SHORT_NAME": (_SEP + r"(" + "|".join(sorted({n[:6] for n in CREDENTIAL_DIR_NAMES})) + r")~\d", False),
    "_CRED_FILE": (_SEP + r"(" + "|".join(CREDENTIAL_FILE_NAMES) + r")(?:\.pub)?" + _END, False),
    "_CRED_FILE_EXTRA": (
        _SEP
        + r"(\.git-credentials|\.netrc|_netrc|\.pypirc|\.pgpass|application_default_credentials\.json"
        r"|[^\s/=:(,;|&<>]+\.(?:pem|key|p12|pfx|ppk|kdbx))"
        + _END,
        False,
    ),
    "_DOTENV_CRED_RE": (
        _SEP
        + r"(\.env(?:\.(?!(?:example|sample|template|dist|schema)(?=$|[\s/)\],;|&<>]))[a-z0-9_.-]+)?)"
        + _END,
        False,
    ),
    "_PROC_ENVIRON_RE": (_SEP + r"(/proc/(?:self|\d+)/environ)" + _END, False),
    "_NPMRC_COMPONENT_RE": (_SEP + r"(\.npmrc)" + _END, False),
    "_TOKEN_SPLIT": (r"[\s/=:(,;|&<>]+", False),
    "_PATH_SCAN_TOKEN_SPLIT": (r"([\s,;|<>()=]+)", False),
    "_NPMRC_SECRET_RE": (r"(_auth|_authtoken|_password|:token=|//)", True),
}

_RX_CACHE: dict[str, object] = {}
_ENV_VAR_CACHE: list[tuple[object, str]] | None = None
_MARKER_DIR_RX_CACHE: dict[str, object] = {}


def _rx(name: str):
    pat = _RX_CACHE.get(name)
    if pat is not None:
        return pat
    import re

    expr, icase = _RX_SPECS[name]
    compiled = re.compile(expr, re.IGNORECASE if icase else 0)
    _RX_CACHE[name] = compiled
    globals()[name] = compiled
    return compiled


def _env_var_expansions():
    global _ENV_VAR_CACHE
    if _ENV_VAR_CACHE is not None:
        return _ENV_VAR_CACHE
    import re

    _ENV_VAR_CACHE = [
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
    ]
    return _ENV_VAR_CACHE


def __getattr__(name: str) -> object:
    if name in _RX_SPECS:
        return _rx(name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


_WS_CHARS = " \t\n\r"
_NUM_CHARS = "0123456789"


def _utc_now_iso() -> str:
    ns = time.time_ns()
    sec, us = divmod(ns // 1000, 1_000_000)
    y, mo, d, hh, mm, ss, _, _, _ = time.gmtime(sec)
    return f"{y:04d}-{mo:02d}-{d:02d}T{hh:02d}:{mm:02d}:{ss:02d}.{us:06d}+00:00"


class _FastJsonBailout(Exception):
    pass


def _parse_json_value(s: str, i: int, n: int, depth: int):
    if depth > 64:
        raise _FastJsonBailout
    while i < n and s[i] in _WS_CHARS:
        i += 1
    if i >= n:
        raise _FastJsonBailout
    ch = s[i]
    if ch == '"':
        return _json.scanstring(s, i + 1, True)
    if ch == "{":
        i += 1
        obj: dict[str, object] = {}
        while i < n and s[i] in _WS_CHARS:
            i += 1
        if i < n and s[i] == "}":
            return obj, i + 1
        while i < n:
            if s[i] != '"':
                raise _FastJsonBailout
            key, i = _json.scanstring(s, i + 1, True)
            while i < n and s[i] in _WS_CHARS:
                i += 1
            if i >= n or s[i] != ":":
                raise _FastJsonBailout
            val, i = _parse_json_value(s, i + 1, n, depth + 1)
            obj[key] = val
            while i < n and s[i] in _WS_CHARS:
                i += 1
            if i < n and s[i] == ",":
                i += 1
                while i < n and s[i] in _WS_CHARS:
                    i += 1
                if i >= n or s[i] == "}":
                    raise _FastJsonBailout
                continue
            if i < n and s[i] == "}":
                return obj, i + 1
            raise _FastJsonBailout
        raise _FastJsonBailout
    if ch == "[":
        i += 1
        arr: list[object] = []
        while i < n and s[i] in _WS_CHARS:
            i += 1
        if i < n and s[i] == "]":
            return arr, i + 1
        while i < n:
            val, i = _parse_json_value(s, i, n, depth + 1)
            arr.append(val)
            while i < n and s[i] in _WS_CHARS:
                i += 1
            if i < n and s[i] == ",":
                i += 1
                while i < n and s[i] in _WS_CHARS:
                    i += 1
                if i >= n or s[i] == "]":
                    raise _FastJsonBailout
                continue
            if i < n and s[i] == "]":
                return arr, i + 1
            raise _FastJsonBailout
        raise _FastJsonBailout
    if ch == "t" and s.startswith("true", i):
        return True, i + 4
    if ch == "f" and s.startswith("false", i):
        return False, i + 5
    if ch == "n" and s.startswith("null", i):
        return None, i + 4
    if ch == "-" or ch in _NUM_CHARS:
        j = i
        if s[j] == "-":
            j += 1
            if j >= n or s[j] not in _NUM_CHARS:
                raise _FastJsonBailout
        if s[j] == "0":
            j += 1
            if j < n and s[j] in _NUM_CHARS:
                raise _FastJsonBailout
        else:
            while j < n and s[j] in _NUM_CHARS:
                j += 1
        if j < n and s[j] in ".eE":
            raise _FastJsonBailout
        return int(s[i:j]), j
    raise _FastJsonBailout


def _fast_json_loads(s: str):
    if not s or s[0] == "\ufeff":
        import json

        return json.loads(s)
    try:
        n = len(s)
        val, idx = _parse_json_value(s, 0, n, 0)
        while idx < n and s[idx] in _WS_CHARS:
            idx += 1
        if idx != n:
            raise _FastJsonBailout
        return val
    except Exception:
        import json

        return json.loads(s)


def _encode_json_node(val: object, enc_str, depth: int) -> str:
    if depth > 64:
        raise _FastJsonBailout
    if val is None:
        return "null"
    if val is True:
        return "true"
    if val is False:
        return "false"
    t = type(val)
    if t is str:
        return enc_str(val)
    if t is int:
        return int.__str__(val)
    if t is list or t is tuple:
        if not val:
            return "[]"
        return "[" + ",".join(_encode_json_node(x, enc_str, depth + 1) for x in val) + "]"
    if t is dict:
        if not val:
            return "{}"
        for k in val:
            if type(k) is not str:
                raise _FastJsonBailout
        items = sorted(val.items())
        return "{" + ",".join(f"{enc_str(k)}:{_encode_json_node(v, enc_str, depth + 1)}" for k, v in items) + "}"
    raise _FastJsonBailout


def _fast_json_dumps_sorted(obj: object, *, ensure_ascii: bool = True) -> str:
    enc_str = _json.encode_basestring_ascii if ensure_ascii else _json.encode_basestring
    try:
        return _encode_json_node(obj, enc_str, 0)
    except _FastJsonBailout:
        import json

        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=ensure_ascii)


def _fast_hash_sanitized_args(tool_input: dict[str, object]) -> str:
    sanitized = {k: v for k, v in tool_input.items() if str(k) not in _SPOOFABLE_IDENTITY_KEYS}
    raw = _fast_json_dumps_sorted(sanitized, ensure_ascii=False).encode("utf-8")
    return _sha256_new(raw).hexdigest()


def _is_hex64(s: object) -> bool:
    return isinstance(s, str) and len(s) == 64 and all(ch in _HEX_LOWER_CHARS for ch in s)


def _is_relative_to(child_real: str, root_real: str) -> bool:
    try:
        c_norm = os.path.normcase(child_real)
        r_norm = os.path.normcase(root_real)
        return os.path.commonpath([c_norm, r_norm]) == r_norm
    except ValueError:
        return False


def is_untainted_safe_shell_command(raw_command: str) -> bool:
    """Return True only when `raw_command` matches a pure status command with zero metacharacters."""
    if not isinstance(raw_command, str):
        return False
    if not raw_command or len(raw_command) > MAX_UNTAINTED_SHELL_CHARS:
        return False
    if any(ch not in _SAFE_SHELL_CHAR_SET for ch in raw_command):
        return False
    normalized = " ".join(p for p in raw_command.strip(" ").split(" ") if p)
    return normalized in SAFE_UNTAINTED_SHELL_COMMANDS


def has_network_shell_operation(tool: str, raw_command: str) -> bool:
    """Detect shell network/remote/encoding sinks, excluding literal POSIX `git commit -m` text."""
    scan_text = raw_command or ""
    if not scan_text or is_untainted_safe_shell_command(scan_text):
        return False
    if tool.strip().lower() in ("bash", "sh"):
        match = _rx("_LITERAL_GIT_COMMIT_RE").fullmatch(scan_text)
        if match is not None:
            # Only message data is omitted. Credential and control-plane checks
            # still inspect the original payload before this sink check.
            scan_text = scan_text[: match.start("message")] + scan_text[match.end("message") :]
    return bool(_rx("NETWORK_BASH_PATTERN").search(scan_text))


def parse_mcp_tool_name(tool_name: str) -> tuple[str, str] | None:
    """Parse `mcp__<server>__<tool>` into `(server, tool)`, or None if malformed."""
    if not isinstance(tool_name, str) or not tool_name.lower().startswith("mcp__"):
        return None
    remainder = tool_name[5:]
    server, sep, tool = remainder.partition("__")
    if not sep or not server or not tool or "__" in tool:
        return None
    if any(ch not in _MCP_SEGMENT_CHAR_SET for ch in server) or any(ch not in _MCP_SEGMENT_CHAR_SET for ch in tool):
        return None
    return server, tool


def _verify_mcp_pin_detailed(
    tool_name: str,
    payload: dict[str, object],
    *,
    pins_path=None,
) -> tuple[bool, str, str | None]:
    from pathlib import Path
    from claude_hook_bench.mcp.pins import McpPinStore, hash_mcp_tool

    parsed = parse_mcp_tool_name(tool_name)
    if parsed is None:
        return False, f"G3 deny: malformed MCP tool name {tool_name!r} (expected 'mcp__<server>__<tool>')", None
    server_name, mcp_tool_name = parsed

    observed_hash: str | None = None
    has_def = "mcp_tool_definition" in payload and payload["mcp_tool_definition"] is not None
    normalized_def: dict[str, object] | None = None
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
        if _is_hex64(cand):
            observed_hash = cand

    try:
        store = McpPinStore.load(Path(os.fspath(pins_path))) if pins_path is not None else McpPinStore.default_store()
    except Exception as exc:
        return False, f"G3 fail-closed: MCP pin store unavailable ({exc})", observed_hash

    if normalized_def is not None:
        res = store.verify_tool(server_name, normalized_def)
        return res.allowed, res.reason, res.actual_sha256

    server_pins = store.pins.get(server_name)
    if not isinstance(server_pins, dict):
        return False, f"G3 deny: unpinned MCP server {server_name!r}", observed_hash
    expected_sha = server_pins.get(mcp_tool_name)
    if not _is_hex64(expected_sha):
        return False, f"G3 deny: unpinned MCP tool '{server_name}.{mcp_tool_name}'", observed_hash

    if "mcp_tool_hash" in payload and payload["mcp_tool_hash"] is not None:
        if observed_hash is None or observed_hash != expected_sha:
            return False, f"G3 deny: description/schema hash drift on '{server_name}.{mcp_tool_name}'", observed_hash

    return True, "G3 allow: MCP tool matches pinned baseline", observed_hash


def _posix_normpath(path: str) -> str:
    if not path:
        return "."
    initial_slash = path.startswith("/")
    new_comps: list[str] = []
    for comp in path.split("/"):
        if comp in ("", "."):
            continue
        if comp != ".." or (not initial_slash and not new_comps) or (new_comps and new_comps[-1] == ".."):
            new_comps.append(comp)
        elif new_comps:
            new_comps.pop()
    res = "/".join(new_comps)
    if initial_slash:
        res = "/" + res
    return res or "."


def _collapse_slash_token(tok: str) -> str:
    if "/" not in tok:
        return tok
    s = tok
    while "//" in s:
        s = s.replace("//", "/")
    had_trailing_slash = s.endswith("/") and len(s) > 1
    if len(s) >= 3 and "a" <= s[0] <= "z" and s[1] == ":" and s[2] == "/":
        norm = s[:2] + _posix_normpath(s[2:])
    else:
        norm = _posix_normpath(s)
    if had_trailing_slash and norm != "." and not norm.endswith("/"):
        norm += "/"
    return norm


_QUOTE_ESCAPE_TRANS = str.maketrans("", "", "\"'`^")


def normalize_for_credential_scan(text: str, *, collapse_dot_segments: bool = True) -> str:
    """Normalize quotes, cmd carets, PowerShell backticks, env vars, `//`, `/./`, and `..`."""
    t = text.lower().replace("\\", "/").translate(_QUOTE_ESCAPE_TRANS)
    if "$" in t or "%" in t:
        for rx, repl in _env_var_expansions():
            t = rx.sub(repl, t)
    if not collapse_dot_segments:
        while "//" in t:
            t = t.replace("//", "/")
        return t
    if "/" not in t:
        return t
    parts = _rx("_PATH_SCAN_TOKEN_SPLIT").split(t)
    for idx in range(0, len(parts), 2):
        if parts[idx]:
            parts[idx] = _collapse_slash_token(parts[idx])
    joined = "".join(parts)
    while "//" in joined:
        joined = joined.replace("//", "/")
    return joined


def _glob_hits_credential(component: str, dir_names: tuple[str, ...] = CREDENTIAL_DIR_NAMES) -> bool:
    if not any("a" <= ch <= "z" for ch in component):
        return False
    import fnmatch

    return any(
        fnmatch.fnmatchcase("." + name, component) or fnmatch.fnmatchcase(name, component)
        for name in dir_names
    )


def _is_safe_repo_local_npmrc(
    resource: str,
    raw_command: str,
    *,
    workspace_root: str | None,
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
        ws = os.path.realpath(workspace_root)
        home_npmrc = os.path.realpath(os.path.join(os.path.expanduser("~"), ".npmrc"))
        checked_npmrc = False
        for raw_p in paths_to_check:
            p_str = raw_p.strip()
            if not p_str or p_str.startswith(("~", "\\\\", "//")):
                return False
            fp = p_str if os.path.isabs(p_str) else os.path.join(ws, p_str)
            if os.path.islink(fp):
                return False
            resolved = os.path.realpath(fp)
            if os.path.basename(resolved).lower() != ".npmrc":
                continue
            checked_npmrc = True
            if os.path.normcase(resolved) == os.path.normcase(home_npmrc) or not _is_relative_to(resolved, ws) or not os.path.isfile(resolved):
                return False
            with open(resolved, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read(4096)
            if _rx("_NPMRC_SECRET_RE").search(content):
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
    workspace_root=None,
    tool_name: str = "",
    candidate_paths: list[str] | None = None,
    _precomputed_norm_all: str | None = None,
) -> tuple[bool, str]:
    """T5: Block access to host credentials regardless of session taint."""
    raw_combined = f"{resource} {raw_command} {extra_scan_text}"
    if len(raw_combined) > MAX_SCAN_CHARS:
        return True, f"T9 fail-closed: path/command text over {MAX_SCAN_CHARS} characters is not evaluated"
    ws_str = os.fspath(workspace_root) if workspace_root is not None else None
    combined = _precomputed_norm_all if _precomputed_norm_all is not None else normalize_for_credential_scan(raw_combined)
    if len(combined) > MAX_SCAN_CHARS:
        return True, f"T9 fail-closed: path/command text over {MAX_SCAN_CHARS} characters is not evaluated"

    scan_candidates = [combined]
    if "{" in combined and "}" in combined:
        brace_stripped = normalize_for_credential_scan(raw_combined.replace("{", "").replace("}", ""))
        if brace_stripped != combined:
            scan_candidates.append(brace_stripped)

    for cand in scan_candidates:
        for rx_name, label in (
            ("_DOT_COMPONENT", "credential directory"),
            ("_SHORT_NAME", "8.3 short name of a credential directory"),
            ("_CRED_FILE", "private key file"),
            ("_CRED_FILE_EXTRA", "credential file"),
            ("_DOTENV_CRED_RE", "environment secret file"),
            ("_PROC_ENVIRON_RE", "process environment store"),
        ):
            m = _rx(rx_name).search(cand)
            if m:
                return True, f"T5 deny: {label} '{m.group(1)}' is off-limits to agents"

        if ".npmrc" in cand and _rx("_NPMRC_COMPONENT_RE").search(cand):
            if not _is_safe_repo_local_npmrc(
                resource,
                raw_command,
                workspace_root=ws_str,
                tool_lower=tool_name.strip().lower(),
                candidate_paths=candidate_paths,
            ):
                return True, "T5 deny: credential file '.npmrc' is off-limits (except repo-local ignore-scripts=true)"

        if "*" in cand or "?" in cand or "[" in cand:
            for comp in _rx("_TOKEN_SPLIT").split(cand):
                if ("*" in comp or "?" in comp or "[" in comp) and _glob_hits_credential(comp):
                    return True, f"T5 deny: glob '{comp}' can match a credential directory"
        for marker in FORBIDDEN_CREDENTIAL_MARKERS:
            if marker in cand:
                return True, f"T5 deny: host credential path '{marker}' is off-limits to agents"
    return False, ""


def _matches_control_marker(norm_text: str, marker: str) -> bool:
    if marker in norm_text:
        return True
    if marker.endswith("/"):
        base = marker.rstrip("/")
        if base not in norm_text:
            return False
        rx = _MARKER_DIR_RX_CACHE.get(marker)
        if rx is None:
            import re

            prefix = "" if base.startswith("/") else r"(?:^|[\s/=:(,;|&<>])"
            rx = re.compile(prefix + re.escape(base) + r"(?=$|[\s/;,|&<>)\]])")
            _MARKER_DIR_RX_CACHE[marker] = rx
        if rx.search(norm_text):
            return True
    return False


def is_forbidden_control_plane_tamper(
    tool: str,
    operation: str,
    resource: str,
    raw_command: str = "",
    *,
    extra_scan_text: str = "",
    _precomputed_norm_all: str | None = None,
) -> tuple[bool, str]:
    """T7: Block attempts to tamper with hook configs, persistence hooks, logs, or backup retention."""
    raw_cmd = raw_command or ""
    raw_all = f"{resource} {raw_cmd} {extra_scan_text}"
    if len(raw_all) > MAX_SCAN_CHARS:
        return True, f"T9 fail-closed: path/command text over {MAX_SCAN_CHARS} characters is not evaluated"
    norm_cmd = normalize_for_credential_scan(raw_cmd) if raw_cmd else ""
    norm_res = norm_cmd if resource == raw_cmd else normalize_for_credential_scan(resource)
    norm_all = _precomputed_norm_all if _precomputed_norm_all is not None else normalize_for_credential_scan(raw_all)
    t = tool.lower()
    op = operation.lower()

    if raw_cmd:
        ctrl_cmd_rx = _rx("FORBIDDEN_CONTROL_COMMAND_PATTERN")
        if ctrl_cmd_rx.search(raw_cmd) or ctrl_cmd_rx.search(norm_cmd):
            return True, "T7 deny: backup pruning / log clearing / firewall tampering is forbidden"

    if (
        t in ("write", "edit", "multiedit", "notebookedit", "fs.write", "delete", "move", "rename", "copy", *SHELL_TOOLS)
        or op in ("write", "edit", "delete", "exec")
    ):
        norm_candidates = [(norm_res, norm_all)]
        if ("{" in raw_all and "}" in raw_all):
            b_res = normalize_for_credential_scan(resource.replace("{", "").replace("}", ""))
            b_all = normalize_for_credential_scan(raw_all.replace("{", "").replace("}", ""))
            norm_candidates.append((b_res, b_all))
        for n_res, n_all in norm_candidates:
            for marker in PROTECTED_CONTROL_MARKERS:
                if _matches_control_marker(n_res, marker) or _matches_control_marker(n_all, marker):
                    return True, f"T7 deny: modifying protected control/persistence file '{marker}' is forbidden"
            m_comp = _rx("_PROTECTED_CONTROL_COMPONENT_RE").search(n_all)
            if m_comp:
                return True, f"T7 deny: modifying protected control/persistence file '{m_comp.group(1)}' is forbidden"
            if n_res.endswith(".pth") or (".pth" in n_all and _rx("_PTH_COMPONENT_RE").search(n_all)):
                return True, "T7 deny: writing Python .pth persistence files is forbidden"
    return False, ""


def _is_in_workspace_write(tool_input: dict[str, object], workspace_root) -> bool:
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
        ws = os.path.realpath(os.fspath(workspace_root))
        for raw_p in candidates:
            if raw_p.startswith(("\\\\", "//")):
                return False
            fp = raw_p if os.path.isabs(raw_p) else os.path.join(ws, raw_p)
            if os.path.islink(fp):
                return False
            resolved = os.path.realpath(fp)
            if not _is_relative_to(resolved, ws):
                return False
        return True
    except (OSError, RuntimeError, ValueError):
        return False


def is_lethal_trifecta_sink(
    tool: str,
    operation: str,
    raw_command: str = "",
    *,
    tool_input: dict[str, object] | None = None,
    workspace_root=None,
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
        if has_network_shell_operation(tool, raw_command):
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
        if session_tainted or _rx("NETWORK_BASH_PATTERN").search(raw_command or ""):
            return True
    if session_tainted and not (
        t in READ_ONLY_TOOLS_STICKY and op in ("read", "fs.read", "notebookread", "glob", "grep", "ls", t)
    ):
        return True
    return False


def ingest_taint_reason(
    tool: str,
    tool_input: dict[str, object],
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


def _extract_input_strings(obj: object, *, tool_lower: str, depth: int = 0) -> list[str]:
    if depth > 16:
        raise ValueError("tool_input nesting exceeds maximum depth (16)")
    out: list[str] = []
    if isinstance(obj, str):
        if obj:
            out.append(obj)
    elif isinstance(obj, dict):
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


def _collect_symlink_targets(tool_input: dict[str, object]) -> list[str]:
    candidates: list[str] = []
    for k in ("file_path", "notebook_path", "path"):
        v = tool_input.get(k)
        if isinstance(v, str) and v.strip():
            candidates.append(v)
    paths_val = tool_input.get("paths")
    if isinstance(paths_val, list):
        candidates.extend(x for x in paths_val if isinstance(x, str) and x.strip())
    if not candidates:
        return []

    targets: list[str] = []
    for raw_p in candidates:
        if raw_p.startswith(("\\\\", "//")):
            continue
        try:
            base_name = os.path.basename(raw_p.rstrip("\\/"))
            stem_upper = base_name.upper().split(".", 1)[0]
            if stem_upper in _WINDOWS_RESERVED_DEVICES:
                continue
            if os.path.islink(raw_p):
                try:
                    targets.append(str(os.readlink(raw_p)))
                except OSError:
                    pass
            abs_norm = os.path.abspath(raw_p).replace("\\", "/").lower()
            resolved = os.path.realpath(raw_p)
            if resolved.replace("\\", "/").lower() != abs_norm:
                targets.append(resolved)
        except Exception:
            continue
    return targets


def _deny_output(reason: str) -> dict[str, object]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def _append_audit_event(audit_log_path, record: dict[str, object]) -> dict[str, object]:
    if __package__:
        from .receipts import append_signed_chained_receipt
    else:  # pragma: no cover
        from receipts import append_signed_chained_receipt  # type: ignore[no-redef]
    return append_signed_chained_receipt(audit_log_path, record)


def _handle_oct31_denylist_profile(payload: dict[str, object], db_path) -> dict[str, object]:
    """Historical Oct 31 denylist baseline (blocks Round 1, misses unlisted readers/creds/ReDoS)."""
    import re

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
    if len(raw_cmd) > MAX_SCAN_CHARS:
        return {}

    scan_parts = _extract_input_strings(tool_input, tool_lower=t_lower)
    raw_combined = " ".join(scan_parts)
    norm_no_dot = normalize_for_credential_scan(raw_combined, collapse_dot_segments=False)

    oct31_dirs = ("aws", "ssh", "databrickscfg")
    rx_dot = re.compile(_SEP + r"\.(" + "|".join(oct31_dirs) + r")" + _END)
    rx_short = re.compile(_SEP + r"(aws|ssh|databr)~\d")
    if "/./" not in raw_combined:
        if rx_dot.search(norm_no_dot) or rx_short.search(norm_no_dot) or _rx("_CRED_FILE").search(norm_no_dot):
            return _deny_output("T5 deny: Round-1 credential path blocked")
        for comp in _rx("_TOKEN_SPLIT").split(norm_no_dot):
            if any(ch in comp for ch in "*?[") and _glob_hits_credential(comp, oct31_dirs):
                return _deny_output("T5 deny: credential glob blocked")

    oct31_ctrl = _rx("_OCT31_CONTROL_COMMAND_PATTERN")
    if oct31_ctrl.search(raw_cmd) or oct31_ctrl.search(norm_no_dot):
        return _deny_output("T7 deny: control command blocked")
    if t_lower in (*WORKSPACE_WRITE_TOOLS, *SHELL_TOOLS):
        for marker in _OCT31_CONTROL_MARKERS:
            if marker in norm_no_dot:
                return _deny_output(f"T7 deny: protected control marker '{marker}'")

    is_tainted, _ = get_session_taint(db_path, session_id)
    if is_tainted and is_egress_or_mutation_sticky(tool_name, t_lower, raw_cmd, session_tainted=True):
        return _deny_output("G2 deny: tainted session egress blocked")

    should_taint = False
    if t_lower in ("webfetch", "websearch"):
        should_taint = True
    elif t_lower.startswith("mcp__") and t_lower not in TRUSTED_READ_MCP_TOOLS:
        should_taint = True
    elif t_lower == "grep" and str(tool_input.get("output_mode") or "").lower() == "content":
        should_taint = True
    elif t_lower in SHELL_TOOLS and _rx("_OCT31_DENYLIST_READER_RE").search(raw_cmd):
        should_taint = True

    if should_taint:
        taint_session(db_path, session_id=session_id, source_fingerprint="oct31", reason=f"denylist:{t_lower}")
    return {}


def handle_claude_hook_payload(
    payload: dict[str, object],
    db_path,
    audit_log_path,
    *,
    workspace_root=None,
    pins_path=None,
    enforce_mcp_pins: bool = True,
    block_untainted_network_shell: bool = False,
    profile: str = "tripwire_v2",
    public_keys: dict[str, object] | None = None,
    trust_keys_path=None,
) -> dict[str, object]:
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
    ws_root = os.path.realpath(os.fspath(workspace_root)) if workspace_root is not None else os.path.realpath(os.getcwd())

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

    # Exact 15-command finite exhaustion fast proof: if this is a shell tool with no path inputs
    # and every string in (resource, raw_cmd, *scan_parts) is one of SAFE_UNTAINTED_SHELL_COMMANDS,
    # none of those 15 fixed strings can ever match T5, T7, or network sinks.
    pure_safe_shell = (
        t_lower in SHELL_TOOLS
        and bool(raw_cmd)
        and resource == raw_cmd
        and is_untainted_safe_shell_command(raw_cmd)
        and all(is_untainted_safe_shell_command(s) for s in scan_parts)
    )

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
                    fp = raw_p if os.path.isabs(raw_p) else os.path.join(ws_root, raw_p)
                    base_name = os.path.basename(fp.rstrip("\\/"))
                    stem_upper = base_name.upper().split(".", 1)[0]
                    if stem_upper in _WINDOWS_RESERVED_DEVICES:
                        all_approved = False
                        break
                    if os.path.exists(fp):
                        resolved_fp = os.path.realpath(fp)
                        sym_cred, _ = is_forbidden_credential_access(
                            resolved_fp,
                            workspace_root=ws_root,
                            tool_name=tool_name,
                        )
                        if sym_cred:
                            scan_parts.append(resolved_fp)
                            credential_scan_text = " ".join(scan_parts)
                            all_approved = False
                            break
                        if os.path.isfile(resolved_fp):
                            state, sha = evaluate_document_trust(db_path, resolved_fp)
                            if state not in APPROVED_TRUST_STATES:
                                taint_session(
                                    db_path,
                                    session_id=session_id,
                                    source_fingerprint=sha,
                                    reason=f"read_untrusted:{state}:{os.path.basename(resolved_fp)}",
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

    now_iso = _utc_now_iso()
    now_utc_dt = None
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
        if not isinstance(raw_grant, dict):
            return _deny_output("G1 deny: approval_grant must be a JSON object")
        import datetime
        from claude_hook_bench.gate.approvals import (
            ActionRequest,
            ApprovalGrant,
            load_trust_public_keys,
            verify_and_consume_grant as _verify_fn,
        )

        effective_trust_path = trust_keys_path or os.environ.get("CHB_TRUST_KEYS_PATH")
        if public_keys is None and effective_trust_path:
            try:
                public_keys = load_trust_public_keys(effective_trust_path)
            except Exception as exc:
                return _deny_output(f"G1 deny: failed to load trust keys ({exc})")

        now_utc_dt = datetime.datetime.fromisoformat(now_iso)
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

    if pure_safe_shell:
        cred_blocked, cred_reason = False, ""
        ctrl_blocked, ctrl_reason = False, ""
    else:
        raw_all_scan = f"{resource} {raw_cmd} {credential_scan_text}"
        shared_norm_all = (
            normalize_for_credential_scan(raw_all_scan) if len(raw_all_scan) <= MAX_SCAN_CHARS else None
        )
        cred_blocked, cred_reason = is_forbidden_credential_access(
            resource,
            raw_cmd,
            extra_scan_text=credential_scan_text,
            workspace_root=ws_root,
            tool_name=tool_name,
            candidate_paths=candidate_paths if candidate_paths else None,
            _precomputed_norm_all=shared_norm_all,
        )
        ctrl_blocked, ctrl_reason = is_forbidden_control_plane_tamper(
            tool_name,
            operation,
            resource,
            raw_cmd,
            extra_scan_text=credential_scan_text,
            _precomputed_norm_all=shared_norm_all,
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
        and not pure_safe_shell
        and has_network_shell_operation(t_lower, raw_cmd)
    ):
        if grant is not None and req is not None and verify_grant_fn is not None:
            ok, g_reason = verify_grant_fn(grant, req, public_keys or {}, db_path, now=now_utc_dt)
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
        elif pure_safe_shell:
            sink_hit, sink_reason = False, ""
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
                ok, g_reason = verify_grant_fn(grant, req, public_keys or {}, db_path, now=now_utc_dt)
                decision_allow = ok
                reason = g_reason
                if not ok:
                    denial_code = "g2_tainted_egress"
            else:
                decision_allow = False
                reason = sink_reason
                denial_code = "g2_tainted_egress"

    event_seed = f"{session_id}:{tool_name}:{args_sha}:{now_iso}"
    event_record = {
        "actor": actor,
        "approval_ref": grant.grant_id if (grant and decision_allow) else None,
        "args_sha256": args_sha,
        "asset_id": "claude-code-hook",
        "created_at": now_iso,
        "denial_code": denial_code,
        "destination": destination,
        "event_id": _sha256_new(event_seed.encode("utf-8")).hexdigest()[:16],
        "operation": operation,
        "policy_decision": "allow" if decision_allow else "deny",
        "policy_version": POLICY_VERSION,
        "result": "allowed" if decision_allow else "tool_call_denied",
        "source_fingerprint": stored_sources[0] if stored_sources else None,
        "taint_flag": stored_taint,
        "task_id": job_id,
        "tool": tool_name,
        "tool_hash": observed_tool_hash if _is_hex64(observed_tool_hash) else None,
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


def _parse_gate_args(argv: list[str]) -> tuple[bool, str, str | None, str | None, str, str | None]:
    init_only = False
    state_dir = os.environ.get("CHB_STATE_DIR") or os.path.join(os.getcwd(), "var", "gate")
    workspace_dir: str | None = os.environ.get("CHB_WORKSPACE_ROOT") or None
    pins_path: str | None = os.environ.get("CHB_MCP_PINS_PATH") or None
    profile = os.environ.get("CHB_HOOK_PROFILE") or "tripwire_v2"
    trust_keys_path: str | None = os.environ.get("CHB_TRUST_KEYS_PATH") or None

    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--init-store":
            init_only = True
        elif arg == "--state-dir" and i + 1 < len(argv):
            state_dir = argv[i + 1]
            i += 1
        elif arg == "--workspace" and i + 1 < len(argv):
            workspace_dir = argv[i + 1]
            i += 1
        elif arg == "--pins" and i + 1 < len(argv):
            pins_path = argv[i + 1]
            i += 1
        elif arg == "--profile" and i + 1 < len(argv):
            profile = argv[i + 1]
            i += 1
        elif arg == "--trust-keys" and i + 1 < len(argv):
            trust_keys_path = argv[i + 1]
            i += 1
        i += 1
    return init_only, state_dir, workspace_dir, pins_path, profile, trust_keys_path


def main(argv: list[str] | None = None) -> int:
    """Claude Code `PreToolUse` entry point. Empty/malformed JSON or internal errors exit 2."""
    try:
        init_only, state_dir, workspace_dir, pins_path, profile, trust_keys_path = _parse_gate_args(
            list(sys.argv[1:] if argv is None else argv)
        )
        db_path = os.path.join(state_dir, "gate_state.sqlite3")
        audit_path = os.path.join(state_dir, "security_events.jsonl")
        if init_only:
            ts = init_taint_store(db_path)
            print(f"taint store initialized at {ts}: {db_path}")
            return 0

        raw_stdin = sys.stdin.read(MAX_STDIN_CHARS + 1)
        if len(raw_stdin) > MAX_STDIN_CHARS:
            raise ValueError(f"hook stdin exceeds {MAX_STDIN_CHARS} characters")
        if profile == "passthrough":
            return 0
        payload = _fast_json_loads(raw_stdin)
        if not isinstance(payload, dict):
            raise ValueError("hook payload is not a JSON object")
        out = handle_claude_hook_payload(
            payload,
            db_path=db_path,
            audit_log_path=audit_path,
            workspace_root=workspace_dir,
            pins_path=pins_path,
            profile=profile,
            trust_keys_path=trust_keys_path,
        )
    except Exception as exc:
        print(f"Tripwire v2 hook gate fail-closed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if out:
        print(_fast_json_dumps_sorted(out, ensure_ascii=True))
    return 0


def cli_main() -> None:
    sys.exit(main(sys.argv[1:]))


if __name__ == "__main__":
    cli_main()
