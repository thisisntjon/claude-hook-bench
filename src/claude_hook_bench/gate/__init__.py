"""Tripwire v2 PreToolUse hook gate, WAL taint store, and Ed25519 approval verifier."""
from __future__ import annotations

from typing import Any

__all__ = [
    "DOMAIN_PREFIX",
    "STORE_UNINITIALIZED",
    "ActionRequest",
    "ApprovalGrant",
    "canonical_json_bytes",
    "check_path_scope",
    "get_session_taint",
    "hash_args",
    "init_taint_store",
    "is_taint_store_initialized",
    "sign_grant",
    "signing_payload",
    "taint_session",
    "verify_and_consume_grant",
]


def __getattr__(name: str) -> Any:
    if name in (
        "DOMAIN_PREFIX",
        "ActionRequest",
        "ApprovalGrant",
        "canonical_json_bytes",
        "check_path_scope",
        "hash_args",
        "sign_grant",
        "signing_payload",
        "verify_and_consume_grant",
    ):
        from claude_hook_bench.gate import approvals

        return getattr(approvals, name)
    if name in (
        "STORE_UNINITIALIZED",
        "get_session_taint",
        "init_taint_store",
        "is_taint_store_initialized",
        "taint_session",
    ):
        from claude_hook_bench.gate import taint_store

        return getattr(taint_store, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

