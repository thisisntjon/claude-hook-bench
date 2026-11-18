"""Defensive session-trace detectors, stateless encrypted Canary v2, and key hygiene auditor."""
from __future__ import annotations

from claude_hook_bench.detect.canary_v2 import (
    SURFACE_IDS,
    TOKEN_PREFIX,
    CanaryClaims,
    VerifiedCanaryEvent,
    classify_replay_request,
    hkdf_sha256,
    mint_canary_token,
    verify_canary_token,
)
from claude_hook_bench.detect.key_hygiene import (
    ARTICLE_REF,
    DEC_15_STATIC_KEY_CUTOFF,
    MAX_CREDENTIAL_TTL_DAYS,
    KeyHygieneFinding,
    KeyHygieneReport,
    audit_config_key_hygiene,
    audit_key_metadata,
)
from claude_hook_bench.detect.trace_rules import (
    DEFAULT_KNOWN_TOOLS,
    TraceAlert,
    TraceHit,
    evaluate_trace_events,
    load_mcp_pin_hashes,
    scan_security_events_log,
)

__all__ = [
    "ARTICLE_REF",
    "DEC_15_STATIC_KEY_CUTOFF",
    "DEFAULT_KNOWN_TOOLS",
    "MAX_CREDENTIAL_TTL_DAYS",
    "SURFACE_IDS",
    "TOKEN_PREFIX",
    "CanaryClaims",
    "KeyHygieneFinding",
    "KeyHygieneReport",
    "TraceAlert",
    "TraceHit",
    "VerifiedCanaryEvent",
    "audit_config_key_hygiene",
    "audit_key_metadata",
    "classify_replay_request",
    "evaluate_trace_events",
    "hkdf_sha256",
    "load_mcp_pin_hashes",
    "mint_canary_token",
    "scan_security_events_log",
    "verify_canary_token",
]
