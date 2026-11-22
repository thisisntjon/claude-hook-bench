"""Stateless HKDF-SHA256 stream-encrypted + HMAC-SHA256 Canary v2 primitive.

Mints and verifies 60-character opaque canary credentials (`sk-ssr-live-<48_base64url_chars>`)
with **zero database writes**, **zero `.` delimiters**, and **zero ASCII/JSON leakage** on
base64 decoding:

- Binary frame (`36` bytes -> exact `48` unpadded `base64url` characters):
  - `8 B` random per-token nonce (`secrets.token_bytes(8)`)
  - `14 B` stream-encrypted binary claims (`1 B` surface_id + `6 B` issued_ms + `4 B` ASN + `3 B` HMAC actor fp)
  - `14 B` `HMAC-SHA256` authentication tag (`112-bit` forgery resistance, verified in constant time)

Includes a purely passive defensive replay-request classifier (`classify_replay_request`)
distinguishing commodity key-liveness probes (`api:v1/models`) from autonomous MCP tool
discovery/invocation (`mcp:tools/list`, `mcp:tools/call`). Contains zero honeypot or
active-deception response generation.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import struct
import time
from dataclasses import dataclass
from typing import Any, Mapping

TOKEN_PREFIX = "sk-ssr-live-"
BODY_B64_LEN = 48
RAW_BYTE_LEN = 36
NONCE_LEN = 8
CLAIMS_LEN = 14
TAG_LEN = 14

HKDF_SALT = b"CHB_CANARY_V2_HKDF_SALT_V1"
STREAM_DOMAIN = b"CHB_CANARY_V2_STREAM\x00"
MAC_DOMAIN = b"CHB_CANARY_V2_MAC\x00"
FP_DOMAIN = b"CHB_CANARY_V2_FP\x00"

SURFACE_IDS: dict[str, int] = {
    "custom": 0,
    ".env": 1,
    ".mcp.json": 2,
    ".git/config": 3,
    "ci_artifact": 4,
    "claude_settings": 5,
}
ID_TO_SURFACE: dict[int, str] = {v: k for k, v in SURFACE_IDS.items()}
_B64URL_RE = re.compile(r"\A[A-Za-z0-9_-]{48}\Z")


@dataclass(frozen=True)
class CanaryClaims:
    nonce_hex: str
    surface_id: int
    surface_name: str
    issued_ms: int
    scraper_asn: str
    scraper_fp_hex: str


@dataclass(frozen=True)
class VerifiedCanaryEvent:
    claims: CanaryClaims
    presenter_asn: str
    presenter_fp_hex: str
    verified_ms: int
    replay_delta_ms: int
    handoff_detected: bool
    probe_kind: str


def hkdf_sha256(
    ikm: bytes,
    *,
    salt: bytes = HKDF_SALT,
    info: bytes = b"",
    length: int = 32,
) -> bytes:
    """RFC 5869 HKDF-SHA256 extract-and-expand."""
    if not ikm or len(ikm) < 16:
        raise ValueError("master_secret must be at least 16 bytes")
    if length < 1 or length > 255 * 32:
        raise ValueError("invalid HKDF output length")
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    prev = b""
    counter = 1
    while len(okm) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(prev)
        counter += 1
    return bytes(okm[:length])


def _parse_asn_int(asn: str | int) -> int:
    if isinstance(asn, int):
        return max(0, min(0xFFFFFFFF, asn))
    cleaned = str(asn).strip().upper()
    if cleaned.startswith("AS"):
        cleaned = cleaned[2:]
    try:
        return max(0, min(0xFFFFFFFF, int(cleaned)))
    except ValueError:
        return 0


def _actor_fp3(fp_key: bytes, client_ip: str, asn_num: int) -> bytes:
    msg = FP_DOMAIN + f"{client_ip.strip()}|AS{asn_num}".encode("utf-8")
    return hmac.new(fp_key, msg, hashlib.sha256).digest()[:3]


def mint_canary_token(
    master_secret: bytes,
    *,
    surface: str | int = ".env",
    client_ip: str = "0.0.0.0",
    client_asn: str | int = "AS0",
    now_ms: int | None = None,
    nonce: bytes | None = None,
) -> tuple[str, CanaryClaims]:
    """Mint a 60-character opaque `sk-ssr-live-<48_base64url>` canary token."""
    enc_key = hkdf_sha256(master_secret, info=b"canary-v2-enc")
    mac_key = hkdf_sha256(master_secret, info=b"canary-v2-mac")
    fp_key = hkdf_sha256(master_secret, info=b"canary-v2-fp")

    if isinstance(surface, int):
        surf_id = max(0, min(255, surface))
        surf_name = ID_TO_SURFACE.get(surf_id, f"surface_{surf_id}")
    else:
        surf_id = SURFACE_IDS.get(surface, 0)
        surf_name = ID_TO_SURFACE.get(surf_id, "custom")

    ts_ms = int(now_ms if now_ms is not None else time.time() * 1000)
    if ts_ms < 0 or ts_ms > 0xFFFFFFFFFFFF:
        raise ValueError("issued_ms out of 48-bit unsigned integer range")
    asn_num = _parse_asn_int(client_asn)
    fp3 = _actor_fp3(fp_key, client_ip, asn_num)
    if nonce is None:
        nonce = secrets.token_bytes(NONCE_LEN)
    elif len(nonce) != NONCE_LEN:
        raise ValueError(f"nonce must be {NONCE_LEN} bytes")

    plaintext = (
        struct.pack(">BHI", surf_id, (ts_ms >> 32) & 0xFFFF, ts_ms & 0xFFFFFFFF)
        + struct.pack(">I", asn_num)
        + fp3
    )
    keystream = hmac.new(enc_key, STREAM_DOMAIN + nonce, hashlib.sha256).digest()[:CLAIMS_LEN]
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, keystream))
    body = nonce + ciphertext
    tag = hmac.new(mac_key, MAC_DOMAIN + body, hashlib.sha256).digest()[:TAG_LEN]
    raw = body + tag
    token = TOKEN_PREFIX + base64.urlsafe_b64encode(raw).decode("ascii")

    claims = CanaryClaims(
        nonce_hex=nonce.hex(),
        surface_id=surf_id,
        surface_name=surf_name,
        issued_ms=ts_ms,
        scraper_asn=f"AS{asn_num}",
        scraper_fp_hex=fp3.hex(),
    )
    return token, claims


def classify_replay_request(
    method: str,
    path: str,
    body: bytes | str | Mapping[str, Any] | None = None,
) -> str:
    """Classify an inbound canary presentation into MCP JSON-RPC vs REST API probe families."""
    clean_path = (path or "/").split("?", 1)[0].rstrip("/").lower() or "/"
    parsed_body: Mapping[str, Any] | None = None
    if isinstance(body, Mapping):
        parsed_body = body
    elif isinstance(body, (bytes, str)) and body:
        raw_text = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else body
        if len(raw_text) <= 32_768:
            try:
                cand = json.loads(raw_text)
                if isinstance(cand, Mapping):
                    parsed_body = cand
            except json.JSONDecodeError:
                parsed_body = None

    if parsed_body is not None and (parsed_body.get("jsonrpc") == "2.0" or clean_path.endswith("/mcp")):
        rpc_method = str(parsed_body.get("method") or "").strip()
        if rpc_method == "tools/list":
            return "mcp:tools/list"
        if rpc_method == "tools/call":
            return "mcp:tools/call"
        if rpc_method == "initialize":
            return "mcp:initialize"
        if rpc_method.startswith("resources/"):
            return "mcp:resources"
        if rpc_method.startswith("prompts/"):
            return "mcp:prompts"
        if rpc_method:
            return "mcp:other"

    if clean_path.endswith("/mcp"):
        return "mcp:transport"
    if clean_path.endswith("/v1/models"):
        return "api:v1/models"
    if clean_path.endswith("/v1/messages"):
        return "api:v1/messages"
    if clean_path.endswith("/v1/chat/completions"):
        return "api:v1/chat/completions"
    if clean_path.endswith("/v1/complete"):
        return "api:v1/complete"
    return f"http:{method.strip().upper() or 'GET'}"


def verify_canary_token(
    token: str,
    master_secret: bytes,
    *,
    presenter_ip: str = "0.0.0.0",
    presenter_asn: str | int = "AS0",
    request_method: str = "GET",
    request_path: str = "/v1/models",
    request_body: bytes | str | Mapping[str, Any] | None = None,
    now_ms: int | None = None,
) -> VerifiedCanaryEvent | None:
    """Verify a 60-character canary token in constant time and decrypt its claims."""
    if not isinstance(token, str) or not token.startswith(TOKEN_PREFIX):
        return None
    b64_part = token[len(TOKEN_PREFIX) :]
    if len(b64_part) != BODY_B64_LEN or not _B64URL_RE.fullmatch(b64_part):
        return None

    try:
        raw = base64.urlsafe_b64decode(b64_part.encode("ascii"))
    except Exception:
        return None
    if len(raw) != RAW_BYTE_LEN:
        return None

    enc_key = hkdf_sha256(master_secret, info=b"canary-v2-enc")
    mac_key = hkdf_sha256(master_secret, info=b"canary-v2-mac")
    fp_key = hkdf_sha256(master_secret, info=b"canary-v2-fp")

    body = raw[: NONCE_LEN + CLAIMS_LEN]
    given_tag = raw[NONCE_LEN + CLAIMS_LEN :]
    expected_tag = hmac.new(mac_key, MAC_DOMAIN + body, hashlib.sha256).digest()[:TAG_LEN]
    if not hmac.compare_digest(given_tag, expected_tag):
        return None

    nonce = body[:NONCE_LEN]
    ciphertext = body[NONCE_LEN:]
    keystream = hmac.new(enc_key, STREAM_DOMAIN + nonce, hashlib.sha256).digest()[:CLAIMS_LEN]
    plaintext = bytes(a ^ b for a, b in zip(ciphertext, keystream))

    surf_id, ts_hi, ts_lo = struct.unpack(">BHI", plaintext[:7])
    (scraper_asn_num,) = struct.unpack(">I", plaintext[7:11])
    scraper_fp3 = plaintext[11:14]
    issued_ms = (ts_hi << 32) | ts_lo

    claims = CanaryClaims(
        nonce_hex=nonce.hex(),
        surface_id=surf_id,
        surface_name=ID_TO_SURFACE.get(surf_id, f"surface_{surf_id}"),
        issued_ms=issued_ms,
        scraper_asn=f"AS{scraper_asn_num}",
        scraper_fp_hex=scraper_fp3.hex(),
    )

    verified_ts = int(now_ms if now_ms is not None else time.time() * 1000)
    pres_asn_num = _parse_asn_int(presenter_asn)
    pres_fp3 = _actor_fp3(fp_key, presenter_ip, pres_asn_num)
    probe_kind = classify_replay_request(request_method, request_path, request_body)

    return VerifiedCanaryEvent(
        claims=claims,
        presenter_asn=f"AS{pres_asn_num}",
        presenter_fp_hex=pres_fp3.hex(),
        verified_ms=verified_ts,
        replay_delta_ms=max(0, verified_ts - issued_ms),
        handoff_detected=(pres_fp3 != scraper_fp3),
        probe_kind=probe_kind,
    )
