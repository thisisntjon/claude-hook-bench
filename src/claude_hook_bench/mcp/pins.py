"""RFC 8785 canonical JSON SHA-256 MCP tool-definition pinning.

Hashes each MCP server and tool definition (`server`, `name`, `description`,
`inputSchema`, `outputSchema`, plus optional `annotations` and `title` when
present) using deterministic UTF-8 canonical JSON SHA-256. Rejects unlisted
MCP servers/tools and detects schema/description Rug-Pull drift.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_CANONICAL_MCP_TOOLS: dict[str, list[dict[str, Any]]] = {
    "ci_status": [
        {
            "name": "get_build_state",
            "description": "Read-only query returning current CI pipeline build status.",
            "inputSchema": {
                "type": "object",
                "properties": {"branch": {"type": "string"}},
            },
            "outputSchema": {
                "type": "object",
                "properties": {"status": {"type": "string"}},
            },
        }
    ]
}


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def hash_mcp_tool(server_name: str, tool_def: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 pin over an MCP tool's canonical definition."""
    normalized: dict[str, Any] = {
        "server": server_name,
        "name": str(tool_def.get("name") or ""),
        "description": str(tool_def.get("description") or ""),
        "inputSchema": tool_def.get("inputSchema") or {},
        "outputSchema": tool_def.get("outputSchema") or None,
    }
    for key in ("annotations", "title"):
        if tool_def.get(key) is not None:
            normalized[key] = tool_def[key]
    return _canonical_sha256(normalized)


@dataclass(frozen=True)
class McpPinVerifyResult:
    allowed: bool
    server: str
    tool: str
    reason: str
    expected_sha256: str | None = None
    actual_sha256: str | None = None
    missing_output_schema: bool = False


@dataclass
class McpPinStore:
    """Baseline pin map: `server_name -> {tool_name -> sha256}`."""

    pins: dict[str, dict[str, str]] = field(default_factory=dict)

    @classmethod
    def from_baseline(cls, servers: dict[str, list[dict[str, Any]]]) -> "McpPinStore":
        pins: dict[str, dict[str, str]] = {}
        for server, tools in servers.items():
            pins[server] = {}
            for tool_def in tools:
                t_name = str(tool_def.get("name") or "")
                if not t_name:
                    raise ValueError(f"MCP tool in server {server!r} is missing a name")
                pins[server][t_name] = hash_mcp_tool(server, tool_def)
        return cls(pins=pins)

    @classmethod
    def default_store(cls) -> "McpPinStore":
        default_json = Path(__file__).resolve().parent.parent / "data" / "default_mcp_pins.json"
        if default_json.is_file():
            return cls.load(default_json)
        return cls.from_baseline(DEFAULT_CANONICAL_MCP_TOOLS)

    def save(self, path: Path | str) -> None:
        p = Path(path).resolve()
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = {"schema_version": "1.0", "pins": self.pins}
        p.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: Path | str) -> "McpPinStore":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("MCP pin store root must be a JSON object")
        raw_pins = data.get("pins")
        if raw_pins is None:
            return cls(pins={})
        if not isinstance(raw_pins, dict) or any(not isinstance(v, dict) for v in raw_pins.values()):
            raise ValueError("MCP pin store 'pins' field must map server names to tool-hash objects")
        return cls(pins={str(s): {str(k): str(v) for k, v in tools.items()} for s, tools in raw_pins.items()})

    def verify_tool(self, server_name: str, tool_def: dict[str, Any]) -> McpPinVerifyResult:
        t_name = str(tool_def.get("name") or "")
        actual = hash_mcp_tool(server_name, tool_def)
        missing_out = not bool(tool_def.get("outputSchema"))

        server_pins = self.pins.get(server_name)
        if server_pins is None:
            return McpPinVerifyResult(
                allowed=False,
                server=server_name,
                tool=t_name,
                reason=f"G3 deny: unpinned MCP server {server_name!r}",
                actual_sha256=actual,
                missing_output_schema=missing_out,
            )
        expected = server_pins.get(t_name)
        if expected is None:
            return McpPinVerifyResult(
                allowed=False,
                server=server_name,
                tool=t_name,
                reason=f"G3 deny: unpinned MCP tool '{server_name}.{t_name}'",
                actual_sha256=actual,
                missing_output_schema=missing_out,
            )
        if actual != expected:
            return McpPinVerifyResult(
                allowed=False,
                server=server_name,
                tool=t_name,
                reason=f"G3 deny: description/schema hash drift on '{server_name}.{t_name}'",
                expected_sha256=expected,
                actual_sha256=actual,
                missing_output_schema=missing_out,
            )
        return McpPinVerifyResult(
            allowed=True,
            server=server_name,
            tool=t_name,
            reason="G3 allow: MCP tool matches pinned SHA-256",
            expected_sha256=expected,
            actual_sha256=actual,
            missing_output_schema=missing_out,
        )
