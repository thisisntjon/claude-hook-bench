"""Exact-action single-use Ed25519 approval grants (`GOLDEN_DOME_APPROVAL_V2`).

Top-level imports use only the Python standard library so `hook_gate.py` incurs
zero startup penalty when no grant is presented. `cryptography` is imported
lazily inside `sign_grant()` and `verify_and_consume_grant()`.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Mapping

from claude_hook_bench.gate.taint_store import STORE_UNINITIALIZED, consume_nonce_atomic

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )

DOMAIN_PREFIX = b"GOLDEN_DOME_APPROVAL_V2\x00"

SPOOFABLE_IDENTITY_KEYS = frozenset(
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


@dataclass(frozen=True)
class ActionRequest:
    actor: str
    job_id: str
    session_id: str
    tool: str
    operation: str
    args_sha256: str
    resource: str
    destination: str | None = None
    tool_version: str = "1.0"
    input_fingerprints: list[str] = field(default_factory=list)
    session_tainted: bool = False
    policy_version: str = "2.0"


@dataclass(frozen=True)
class ApprovalGrant:
    grant_id: str
    key_id: str
    actor: str
    job_id: str
    session_id: str
    tool: str
    tool_version: str
    operation: str
    args_sha256: str
    resource: str
    destination: str | None
    input_fingerprints: list[str]
    scope_restrictions: list[str]
    policy_version: str
    expires_at: datetime.datetime
    nonce: str
    signature_b64: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ApprovalGrant":
        raw_exp = data["expires_at"]
        if isinstance(raw_exp, datetime.datetime):
            exp = raw_exp
        else:
            exp = datetime.datetime.fromisoformat(str(raw_exp).replace("Z", "+00:00"))
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=datetime.timezone.utc)
        return cls(
            grant_id=str(data["grant_id"]),
            key_id=str(data["key_id"]),
            actor=str(data["actor"]),
            job_id=str(data["job_id"]),
            session_id=str(data["session_id"]),
            tool=str(data["tool"]),
            tool_version=str(data.get("tool_version") or "1.0"),
            operation=str(data["operation"]),
            args_sha256=str(data["args_sha256"]),
            resource=str(data["resource"]),
            destination=str(data["destination"]) if data.get("destination") is not None else None,
            input_fingerprints=[str(x) for x in (data.get("input_fingerprints") or [])],
            scope_restrictions=[str(x) for x in (data.get("scope_restrictions") or [])],
            policy_version=str(data.get("policy_version") or "2.0"),
            expires_at=exp,
            nonce=str(data["nonce"]),
            signature_b64=str(data["signature_b64"]),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "key_id": self.key_id,
            "actor": self.actor,
            "job_id": self.job_id,
            "session_id": self.session_id,
            "tool": self.tool,
            "tool_version": self.tool_version,
            "operation": self.operation,
            "args_sha256": self.args_sha256,
            "resource": self.resource,
            "destination": self.destination,
            "input_fingerprints": list(self.input_fingerprints),
            "scope_restrictions": list(self.scope_restrictions),
            "policy_version": self.policy_version,
            "expires_at": _iso_utc(self.expires_at),
            "nonce": self.nonce,
            "signature_b64": self.signature_b64,
        }


def canonical_json_bytes(obj: object) -> bytes:
    """RFC 8785-style deterministic JSON (UTF-8, sorted keys, compact separators)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def strip_spoofed_identity_fields(args: object) -> object:
    """Remove model-supplied privilege/identity override keys before hashing."""
    if isinstance(args, Mapping):
        return {k: v for k, v in args.items() if str(k) not in SPOOFABLE_IDENTITY_KEYS}
    return args if args is not None else {}


def hash_args(args: object) -> str:
    """Compute a 64-hex SHA-256 over any args structure (never empty)."""
    if isinstance(args, bytes):
        raw = args
    elif isinstance(args, str):
        raw = args.encode("utf-8")
    else:
        raw = canonical_json_bytes(args if args is not None else {})
    return hashlib.sha256(raw).hexdigest()


def _iso_utc(dt: datetime.datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    else:
        dt = dt.astimezone(datetime.timezone.utc)
    return dt.isoformat()


def signing_payload(
    *,
    grant_id: str,
    key_id: str,
    actor: str,
    job_id: str,
    session_id: str,
    tool: str,
    tool_version: str,
    operation: str,
    args_sha256: str,
    resource: str,
    destination: str | None,
    input_fingerprints: list[str],
    scope_restrictions: list[str],
    policy_version: str,
    expires_at: datetime.datetime,
    nonce: str,
) -> bytes:
    body = {
        "actor": actor,
        "args_sha256": args_sha256,
        "destination": destination,
        "expires_at": _iso_utc(expires_at),
        "grant_id": grant_id,
        "input_fingerprints": list(input_fingerprints),
        "job_id": job_id,
        "key_id": key_id,
        "nonce": nonce,
        "operation": operation,
        "policy_version": policy_version,
        "resource": resource,
        "scope_restrictions": list(scope_restrictions),
        "session_id": session_id,
        "tool": tool,
        "tool_version": tool_version,
    }
    return DOMAIN_PREFIX + canonical_json_bytes(body)


def check_path_scope(resource: str, scope_restrictions: list[str]) -> bool:
    """Verify `resource` resolves inside at least one allowed scope via `Path.is_relative_to`."""
    if not scope_restrictions:
        return True
    try:
        target = Path(resource).resolve()
    except (OSError, RuntimeError, ValueError):
        return False
    for allowed in scope_restrictions:
        try:
            root = Path(allowed).resolve()
        except (OSError, RuntimeError, ValueError):
            continue
        if target.is_relative_to(root):
            return True
    return False


def sign_grant(
    private_key: "Ed25519PrivateKey",
    *,
    grant_id: str,
    key_id: str,
    req: ActionRequest,
    scope_restrictions: list[str] | None = None,
    expires_at: datetime.datetime,
    nonce: str,
) -> ApprovalGrant:
    """Sign an exact-action `ApprovalGrant` with an `Ed25519PrivateKey`."""
    scopes = list(scope_restrictions or [])
    payload = signing_payload(
        grant_id=grant_id,
        key_id=key_id,
        actor=req.actor,
        job_id=req.job_id,
        session_id=req.session_id,
        tool=req.tool,
        tool_version=req.tool_version,
        operation=req.operation,
        args_sha256=req.args_sha256,
        resource=req.resource,
        destination=req.destination,
        input_fingerprints=req.input_fingerprints,
        scope_restrictions=scopes,
        policy_version=req.policy_version,
        expires_at=expires_at,
        nonce=nonce,
    )
    sig = private_key.sign(payload)
    return ApprovalGrant(
        grant_id=grant_id,
        key_id=key_id,
        actor=req.actor,
        job_id=req.job_id,
        session_id=req.session_id,
        tool=req.tool,
        tool_version=req.tool_version,
        operation=req.operation,
        args_sha256=req.args_sha256,
        resource=req.resource,
        destination=req.destination,
        input_fingerprints=list(req.input_fingerprints),
        scope_restrictions=scopes,
        policy_version=req.policy_version,
        expires_at=expires_at,
        nonce=nonce,
        signature_b64=base64.b64encode(sig).decode("ascii"),
    )


def verify_and_consume_grant(
    grant: ApprovalGrant,
    req: ActionRequest,
    public_keys: Mapping[str, "Ed25519PublicKey"],
    db_path: Path | str,
    *,
    now: datetime.datetime | None = None,
) -> tuple[bool, str]:
    """Verify Ed25519 signature, exact-action claims, and atomically consume the nonce."""
    try:
        from cryptography.exceptions import InvalidSignature
    except ImportError:
        try:
            import site

            site.main()
            from cryptography.exceptions import InvalidSignature
        except ImportError:
            return False, "G1 deny: optional 'cryptography' package is required to verify Ed25519 grants"

    if STORE_UNINITIALIZED in req.input_fingerprints:
        return False, "G2 deny: taint store is uninitialized; nonce history is unavailable"
    if not public_keys:
        return False, "G1 deny: empty trust root (no public keys configured)"
    pub = public_keys.get(grant.key_id)
    if pub is None:
        return False, f"G1 deny: unknown signing key_id {grant.key_id!r}"

    payload = signing_payload(
        grant_id=grant.grant_id,
        key_id=grant.key_id,
        actor=grant.actor,
        job_id=grant.job_id,
        session_id=grant.session_id,
        tool=grant.tool,
        tool_version=grant.tool_version,
        operation=grant.operation,
        args_sha256=grant.args_sha256,
        resource=grant.resource,
        destination=grant.destination,
        input_fingerprints=grant.input_fingerprints,
        scope_restrictions=grant.scope_restrictions,
        policy_version=grant.policy_version,
        expires_at=grant.expires_at,
        nonce=grant.nonce,
    )
    try:
        raw_sig = base64.b64decode(grant.signature_b64, validate=True)
        pub.verify(raw_sig, payload)
    except (InvalidSignature, ValueError, TypeError):
        return False, "G1 deny: Ed25519 signature verification failed"

    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=datetime.timezone.utc)
    exp = grant.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=datetime.timezone.utc)
    if current_time >= exp:
        return False, "G1 deny: approval grant has expired"

    for field_name in (
        "actor",
        "job_id",
        "session_id",
        "tool",
        "tool_version",
        "operation",
        "args_sha256",
        "resource",
        "destination",
        "policy_version",
    ):
        g_val = getattr(grant, field_name)
        r_val = getattr(req, field_name)
        if g_val != r_val:
            return False, f"G1 deny: {field_name} mismatch ({r_val!r} != {g_val!r})"

    if list(grant.input_fingerprints) != list(req.input_fingerprints):
        return False, "G1 deny: input_fingerprints mismatch"

    if not check_path_scope(req.resource, grant.scope_restrictions):
        return False, f"G1 deny: resource {req.resource!r} outside scope_restrictions"

    if not consume_nonce_atomic(db_path, grant.nonce, grant.grant_id, _iso_utc(current_time)):
        return False, f"G1 deny: replayed approval nonce or uninitialized store ({grant.nonce!r})"

    return True, f"G1 allow: verified single-use grant {grant.grant_id}"
