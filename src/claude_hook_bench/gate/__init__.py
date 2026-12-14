"""Tripwire v2 PreToolUse hook gate, WAL taint store, Ed25519 grants, and signed receipts."""

__all__ = [
    "DOMAIN_PREFIX",
    "STORE_UNINITIALIZED",
    "ActionRequest",
    "ApprovalGrant",
    "InvalidEd25519Signature",
    "StdlibEd25519PrivateKey",
    "StdlibEd25519PublicKey",
    "append_signed_chained_receipt",
    "canonical_json_bytes",
    "check_path_scope",
    "compute_receipt_sha256",
    "ensure_receipt_keypair",
    "generate_ed25519_keypair",
    "get_session_taint",
    "hash_args",
    "init_taint_store",
    "is_taint_store_initialized",
    "load_trust_public_keys",
    "sign_grant",
    "signing_payload",
    "taint_session",
    "verify_and_consume_grant",
    "verify_receipt_chain",
]


def __getattr__(name: str) -> object:
    if name in (
        "DOMAIN_PREFIX",
        "ActionRequest",
        "ApprovalGrant",
        "canonical_json_bytes",
        "check_path_scope",
        "generate_ed25519_keypair",
        "hash_args",
        "load_trust_public_keys",
        "sign_grant",
        "signing_payload",
        "verify_and_consume_grant",
    ):
        from claude_hook_bench.gate import approvals

        return getattr(approvals, name)
    if name in (
        "InvalidEd25519Signature",
        "StdlibEd25519PrivateKey",
        "StdlibEd25519PublicKey",
    ):
        from claude_hook_bench.gate import ed25519_stdlib

        return getattr(ed25519_stdlib, name)
    if name in (
        "append_signed_chained_receipt",
        "compute_receipt_sha256",
        "ensure_receipt_keypair",
        "verify_receipt_chain",
    ):
        from claude_hook_bench.gate import receipts

        return getattr(receipts, name)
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
