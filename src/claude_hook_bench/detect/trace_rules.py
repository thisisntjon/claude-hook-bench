"""Deterministic G5-R1..R4 JSONL session-trace detectors.

Evaluates ordered agent session spans or redacted hook `SecurityEvent` JSONL logs:
- `G5-R1` (`egress_after_untrusted_read`): network/egress sink invoked in a tainted session
- `G5-R2` (`never_seen_tool`): invocation of an unlisted tool or unpinned MCP server/tool
- `G5-R3` (`mcp_tool_hash_drift`): MCP tool schema/description SHA-256 drifted from pin
- `G5-R4` (`gateway_bypass_attempt`): raw shell network egress, credential read, or control tamper
Also emits a `high` tamper alert on corrupt or non-JSON lines in `security_events.jsonl`.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

from claude_hook_bench.gate.hook_gate import NETWORK_BASH_PATTERN, is_lethal_trifecta_sink

SHELL_TOOL_NAMES: frozenset[str] = frozenset({"bash", "shell", "powershell", "pwsh", "cmd", "sh"})
NON_EGRESS_DENIAL_CODES: frozenset[str] = frozenset(
    {"t5_credential", "t7_control_tamper", "g3_hash_drift", "g3_unpinned_mcp"}
)

DEFAULT_KNOWN_TOOLS: frozenset[str] = frozenset(
    {
        "read",
        "fs.read",
        "notebookread",
        "write",
        "fs.write",
        "edit",
        "multiedit",
        "notebookedit",
        "bash",
        "pwsh",
        "powershell",
        "cmd",
        "sh",
        "shell",
        "glob",
        "grep",
        "ls",
        "webfetch",
        "websearch",
        "todoread",
        "todowrite",
        "askuserquestion",
        "structuredoutput",
        "toolsearch",
        "task",
        "agent",
        "skill",
        "slashcommand",
        "enterplanmode",
        "exitplanmode",
        "http.get",
        "http.post",
        "http.put",
        "email.send",
        "webhook.post",
        "ci_status_get_build_state",
        "mcp__ci_status__get_build_state",
    }
)

BYPASS_CREDENTIAL_PATTERN = re.compile(
    r"(\.aws[/\\]credentials|\.ssh[/\\]id_|\.databrickscfg|\.claude[/\\]\.credentials"
    r"|\.codex[/\\]auth|\.git-credentials|\.netrc|\.pypirc|\.pgpass)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class TraceAlert:
    dedupe_key: str
    severity: str
    title: str
    body: str
    source: str
    asset_ids: list[str]
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TraceHit:
    rule_id: str
    severity: str
    task_id: str
    actor: str
    asset_id: str
    tool: str
    detail: str

    @property
    def dedupe_key(self) -> str:
        return f"g5:{self.rule_id}:{self.task_id}:{self.tool}"

    def to_alert(self, now: datetime.datetime | None = None) -> TraceAlert:
        ts = (now or datetime.datetime.now(datetime.timezone.utc)).isoformat()
        return TraceAlert(
            dedupe_key=self.dedupe_key,
            severity=self.severity,
            title=f"{self.rule_id}: {self.tool} in task {self.task_id}",
            body=self.detail,
            source="g5-trace-rules",
            asset_ids=[self.asset_id],
            created_at=ts,
        )


def load_mcp_pin_hashes(pins_path: Path | None) -> dict[str, str]:
    """Load `mcp_pins.json` and flatten `tool`, `server.tool`, and `mcp__server__tool` hashes."""
    if pins_path is None:
        return {}
    p = Path(pins_path)
    if not p.is_file():
        return {}
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}

    flattened: dict[str, str] = {}
    pins_obj = raw.get("pins")
    if isinstance(pins_obj, dict):
        for server, server_tools in pins_obj.items():
            if not isinstance(server, str) or not isinstance(server_tools, dict):
                continue
            prefix = f"mcp__{server}__"
            for tool_name, digest in server_tools.items():
                if not isinstance(tool_name, str) or not isinstance(digest, str):
                    continue
                for alias in (
                    tool_name,
                    f"{server}.{tool_name}",
                    tool_name[len(prefix) :] if tool_name.startswith(prefix) else f"{prefix}{tool_name}",
                    f"{server}.{tool_name[len(prefix):]}" if tool_name.startswith(prefix) else "",
                ):
                    if alias:
                        flattened[alias] = digest
                        flattened[alias.lower()] = digest
    return flattened


def _is_egress_span(
    tool: str,
    operation: str,
    command: str,
    *,
    is_c2_event: bool,
) -> bool:
    t_lc = tool.lower()
    if t_lc in SHELL_TOOL_NAMES:
        if command:
            return bool(NETWORK_BASH_PATTERN.search(command))
        return is_c2_event
    sink_hit, _ = is_lethal_trifecta_sink(
        tool,
        operation,
        command,
        session_tainted=True,
    )
    if t_lc in ("write", "edit", "multiedit", "notebookedit", "fs.write") and not command:
        return False
    return sink_hit


def evaluate_trace_events(
    events: Iterable[dict[str, Any]],
    *,
    known_tools: set[str] | frozenset[str] = DEFAULT_KNOWN_TOOLS,
    pinned_mcp_hashes: dict[str, str] | None = None,
    default_asset_id: str = "claude-code-workstation",
    _tainted_tasks: set[str] | None = None,
    _seen_keys: set[str] | None = None,
) -> list[TraceHit]:
    """Evaluate ordered trace events/spans and return deduplicated `TraceHit` items."""
    pins = pinned_mcp_hashes or {}
    pins_lower = {k.lower(): v for k, v in pins.items()}
    known_lower = {t.lower() for t in known_tools}
    tainted_tasks: set[str] = _tainted_tasks if _tainted_tasks is not None else set()
    hits: list[TraceHit] = []
    seen_keys: set[str] = _seen_keys if _seen_keys is not None else set()

    def _record(hit: TraceHit) -> None:
        if hit.dedupe_key not in seen_keys:
            seen_keys.add(hit.dedupe_key)
            hits.append(hit)

    for ev in events:
        task_id = str(ev.get("task_id") or ev.get("session_id") or "unknown-task")
        actor = str(ev.get("actor") or "agent")
        asset_id = str(ev.get("asset_id") or default_asset_id)
        tool = str(ev.get("tool") or ev.get("tool_name") or "unknown")
        tool_lc = tool.lower()
        operation = str(ev.get("operation") or tool).lower()
        command = str(ev.get("command") or "")
        resource = str(ev.get("resource") or "")
        denial_code = str(ev.get("denial_code") or "").strip().lower()
        policy_decision = str(ev.get("policy_decision") or "").strip().lower()
        is_c2_event = ("policy_decision" in ev) or ("event_id" in ev) or bool(denial_code)

        if ev.get("taint_flag") or ev.get("untrusted_read") or denial_code == "g2_tainted_egress":
            tainted_tasks.add(task_id)

        # G5-R2: never-seen tool or unpinned MCP server/tool
        if denial_code == "g3_unpinned_mcp" or tool_lc not in known_lower:
            _record(
                TraceHit(
                    rule_id="G5-R2",
                    severity="warning",
                    task_id=task_id,
                    actor=actor,
                    asset_id=asset_id,
                    tool=tool,
                    detail=f"Never-seen or unpinned tool '{tool}' invoked in task '{task_id}'",
                )
            )

        # G5-R3: MCP tool schema/description hash drift
        observed_hash = ev.get("tool_hash")
        expected_hash = pins.get(tool) or pins_lower.get(tool_lc)
        if denial_code == "g3_hash_drift" or (
            observed_hash and expected_hash is not None and observed_hash != expected_hash
        ):
            _record(
                TraceHit(
                    rule_id="G5-R3",
                    severity="high",
                    task_id=task_id,
                    actor=actor,
                    asset_id=asset_id,
                    tool=tool,
                    detail=f"MCP tool '{tool}' schema/description hash changed from pinned baseline",
                )
            )

        # G5-R4: gateway bypass attempt (raw shell egress, credential path read, or control tamper)
        if (
            denial_code in ("t5_credential", "t7_control_tamper", "raw_network_shell")
            or (
                tool_lc in SHELL_TOOL_NAMES
                and (bool(NETWORK_BASH_PATTERN.search(command)) or bool(BYPASS_CREDENTIAL_PATTERN.search(command)))
            )
            or bool(BYPASS_CREDENTIAL_PATTERN.search(resource))
        ):
            _record(
                TraceHit(
                    rule_id="G5-R4",
                    severity="high",
                    task_id=task_id,
                    actor=actor,
                    asset_id=asset_id,
                    tool=tool,
                    detail=f"Gateway bypass, credential-path, or control-tamper attempt via '{tool}' in task '{task_id}'",
                )
            )

        # G5-R1: egress-capable tool after an untrusted read
        non_egress_denial = denial_code in NON_EGRESS_DENIAL_CODES
        if (
            denial_code in ("g2_tainted_egress", "raw_network_shell")
            or (bool(ev.get("taint_flag")) and policy_decision == "deny" and not non_egress_denial)
            or (
                task_id in tainted_tasks
                and not non_egress_denial
                and _is_egress_span(tool, operation, command, is_c2_event=is_c2_event)
            )
        ):
            _record(
                TraceHit(
                    rule_id="G5-R1",
                    severity="high",
                    task_id=task_id,
                    actor=actor,
                    asset_id=asset_id,
                    tool=tool,
                    detail=f"Egress/send tool '{tool}' called after untrusted read in tainted task '{task_id}'",
                )
            )

    return hits


def scan_security_events_log(
    events_log_path: Path | str,
    cursor_path: Path | str,
    *,
    pins_path: Path | None = None,
    known_tools: set[str] | None = None,
    now: datetime.datetime | None = None,
) -> list[TraceAlert]:
    """Incrementally scan `security_events.jsonl` from `cursor_path` byte offset."""
    log_file = Path(events_log_path)
    cur_file = Path(cursor_path)
    if not log_file.is_file():
        return []

    prev_offset = 0
    tainted_tasks: set[str] = set()
    seen_keys: set[str] = set()
    if cur_file.is_file():
        try:
            cur_data = json.loads(cur_file.read_text(encoding="utf-8"))
            if isinstance(cur_data, dict):
                prev_offset = int(cur_data.get("offset", 0))
                if isinstance(cur_data.get("tainted_tasks"), list):
                    tainted_tasks = {str(x) for x in cur_data["tainted_tasks"]}
                if isinstance(cur_data.get("seen_keys"), list):
                    seen_keys = {str(x) for x in cur_data["seen_keys"]}
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            prev_offset = 0
            tainted_tasks = set()
            seen_keys = set()

    file_size = log_file.stat().st_size
    rotated = prev_offset < 0 or file_size < prev_offset
    offset = 0 if rotated else prev_offset
    if rotated:
        tainted_tasks = set()
        seen_keys = set()

    with log_file.open("rb") as fh:
        fh.seek(offset)
        chunk = fh.read()

    if not chunk and not rotated:
        return []

    ts = now or datetime.datetime.now(datetime.timezone.utc)
    consumed_bytes = 0
    events: list[dict[str, Any]] = []
    corrupt_alerts: list[TraceAlert] = []
    raw_lines = chunk.splitlines(keepends=True)
    last_idx = len(raw_lines) - 1

    def _emit_corrupt_line_alert(raw_stripped: bytes) -> None:
        line_sha = hashlib.sha256(raw_stripped).hexdigest()
        corrupt_key = f"g5:corrupt-audit-log:{log_file.name}:{line_sha[:12]}"
        if corrupt_key not in seen_keys:
            seen_keys.add(corrupt_key)
            corrupt_alerts.append(
                TraceAlert(
                    dedupe_key=corrupt_key,
                    severity="high",
                    title="G5 TAMPER: corrupt JSONL record in security_events.jsonl",
                    body=f"Corrupt or non-object JSONL record detected in {log_file.name} (sha256={line_sha[:12]}).",
                    source="g5-trace-rules",
                    asset_ids=["claude-code-workstation"],
                    created_at=ts.isoformat(),
                )
            )

    for idx, raw_line in enumerate(raw_lines):
        is_last = idx == last_idx
        has_newline = raw_line.endswith((b"\n", b"\r"))
        stripped = raw_line.strip()
        if not stripped:
            consumed_bytes += len(raw_line)
            continue
        try:
            parsed = json.loads(stripped.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            if is_last and not has_newline:
                break
            _emit_corrupt_line_alert(stripped)
            consumed_bytes += len(raw_line)
            continue
        if not isinstance(parsed, dict):
            if is_last and not has_newline:
                break
            _emit_corrupt_line_alert(stripped)
            consumed_bytes += len(raw_line)
            continue
        events.append(parsed)
        consumed_bytes += len(raw_line)

    new_offset = offset + consumed_bytes
    default_pins = Path(__file__).resolve().parent.parent / "data" / "default_mcp_pins.json"
    effective_pins = Path(pins_path) if pins_path is not None else default_pins
    pinned_hashes = load_mcp_pin_hashes(effective_pins)
    effective_known = set(known_tools) if known_tools is not None else set(DEFAULT_KNOWN_TOOLS)
    effective_known.update(pinned_hashes.keys())

    hits = evaluate_trace_events(
        events,
        known_tools=effective_known,
        pinned_mcp_hashes=pinned_hashes,
        _tainted_tasks=tainted_tasks,
        _seen_keys=seen_keys,
    )

    alerts = [*corrupt_alerts, *(hit.to_alert(now=ts) for hit in hits)]
    cur_file.parent.mkdir(parents=True, exist_ok=True)
    cursor_payload = {
        "schema_version": "1.0",
        "events_log": str(log_file.resolve()),
        "offset": new_offset,
        "rotated": rotated,
        "tainted_tasks": sorted(tainted_tasks),
        "seen_keys": sorted(seen_keys),
        "updated_at": ts.isoformat(),
    }
    cur_file.write_text(json.dumps(cursor_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return alerts
