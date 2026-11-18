"""MCP schema pinning and Claude Code settings/MCP security auditor."""
from __future__ import annotations

from typing import Any

__all__ = [
    "DEFAULT_CANONICAL_MCP_TOOLS",
    "ConfigAuditFinding",
    "McpPinStore",
    "McpPinVerifyResult",
    "audit_config_data",
    "audit_config_file",
    "audit_workspace_configs",
    "hash_mcp_tool",
]


def __getattr__(name: str) -> Any:
    if name in ("DEFAULT_CANONICAL_MCP_TOOLS", "McpPinStore", "McpPinVerifyResult", "hash_mcp_tool"):
        from claude_hook_bench.mcp import pins

        return getattr(pins, name)
    if name in ("ConfigAuditFinding", "audit_config_data", "audit_config_file", "audit_workspace_configs"):
        from claude_hook_bench.mcp import config_audit

        return getattr(config_audit, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

