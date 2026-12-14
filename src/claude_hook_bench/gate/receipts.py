"""Tamper-evident SHA-256 hash-chained and RFC 8032 Ed25519-signed decision receipts.

Every `PreToolUse` evaluation appends a JSONL receipt record containing:
- `seq`: contiguous 1-based sequence number (`1, 2, ...`)
- `args_sha256`: canonical SHA-256 digest of sanitized `tool_input`
- `prev_receipt_sha256`: `"0"*64` at `seq == 1`, else the prior line's `receipt_sha256`
- `receipt_sha256`: domain-separated SHA-256 over the canonical unsigned receipt JSON
- `receipt_key_id`: 16-hex SHA-256 fingerprint of the 32-byte Ed25519 public key
- `receipt_sig_b64`: RFC 8032 Ed25519 signature over `CHB_RECEIPT_SIG_V2\\x00 + receipt_sha256_bytes`

If an existing non-empty `security_events.jsonl` ends with a corrupt or truncated receipt,
`append_signed_chained_receipt` raises `ValueError` so `hook_gate.py` fails closed (`T9`).
"""
import _json
import binascii
import os

try:
    from _sha256 import sha256 as _sha256_new
except ImportError:  # pragma: no cover
    from hashlib import sha256 as _sha256_new

if __package__:
    from .ed25519_stdlib import (
        InvalidEd25519Signature,
        StdlibEd25519PrivateKey,
        StdlibEd25519PublicKey,
    )
else:  # pragma: no cover
    from ed25519_stdlib import (  # type: ignore[no-redef]
        InvalidEd25519Signature,
        StdlibEd25519PrivateKey,
        StdlibEd25519PublicKey,
    )

RECEIPT_HASH_DOMAIN = b"CHB_RECEIPT_V2\x00"
RECEIPT_SIG_DOMAIN = b"CHB_RECEIPT_SIG_V2\x00"
GENESIS_PREV_HASH = "0" * 64
SIGNING_KEY_FILENAME = "receipt_signing.key"
VERIFY_PUB_FILENAME = "receipt_verify.pub"

_HEX_CHARS = frozenset("0123456789abcdef")
_UNSIGNED_EXCLUDED_KEYS = frozenset({"receipt_sha256", "receipt_sig_b64"})


def _is_hex(s: object, length: int) -> bool:
    return isinstance(s, str) and len(s) == length and all(c in _HEX_CHARS for c in s)


def _encode_canonical_node(val: object, depth: int = 0) -> str:
    if depth > 64:
        raise ValueError("JSON nesting depth exceeded")
    if val is None:
        return "null"
    if val is True:
        return "true"
    if val is False:
        return "false"
    t = type(val)
    if t is str:
        return _json.encode_basestring_ascii(val)
    if t is int:
        return int.__str__(val)
    if t is list or t is tuple:
        return "[" + ",".join(_encode_canonical_node(x, depth + 1) for x in val) + "]"
    if t is dict:
        items = sorted(val.items())
        return "{" + ",".join(
            f"{_json.encode_basestring_ascii(str(k))}:{_encode_canonical_node(v, depth + 1)}"
            for k, v in items
        ) + "}"
    import json

    return json.dumps(val, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_receipt_sha256(record: dict[str, object]) -> str:
    unsigned = {k: v for k, v in record.items() if k not in _UNSIGNED_EXCLUDED_KEYS}
    canonical = _encode_canonical_node(unsigned).encode("ascii")
    return _sha256_new(RECEIPT_HASH_DOMAIN + canonical).hexdigest()


def pubkey_fingerprint(pub_bytes: bytes) -> str:
    return _sha256_new(pub_bytes).hexdigest()[:16]


def ensure_receipt_keypair(state_dir) -> tuple[str, str]:
    """Ensure `<state_dir>/receipt_signing.key` and `receipt_verify.pub` exist; return `(key_id, pub_hex)`."""
    d = os.path.realpath(os.fspath(state_dir))
    os.makedirs(d, exist_ok=True)
    sk_path = os.path.join(d, SIGNING_KEY_FILENAME)
    pk_path = os.path.join(d, VERIFY_PUB_FILENAME)

    seed_bytes: bytes | None = None
    if os.path.isfile(sk_path):
        try:
            with open(sk_path, "r", encoding="utf-8") as fh:
                raw_text = fh.read(256).strip().lower()
            seed_part = raw_text.split(":", 1)[0]
            if _is_hex(seed_part, 64):
                seed_bytes = bytes.fromhex(seed_part)
        except OSError:
            seed_bytes = None

    if seed_bytes is None:
        seed_bytes = os.urandom(32)

    priv = StdlibEd25519PrivateKey.from_private_bytes(seed_bytes)
    pub_raw = priv.public_key().public_bytes_raw()
    pub_hex = pub_raw.hex()
    kid = pubkey_fingerprint(pub_raw)
    with open(sk_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(f"{seed_bytes.hex()}:{pub_hex}:{kid}\n")
    try:
        os.chmod(sk_path, 0o600)
    except OSError:
        pass
    with open(pk_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(f"{kid}:{pub_hex}\n")
    return kid, pub_hex


_WS_CHARS = " \t\n\r"
_NUM_CHARS = "0123456789"


def _fast_parse_json(s: str, i: int, n: int, depth: int):
    if depth > 64:
        raise ValueError("JSON depth exceeded")
    while i < n and s[i] in _WS_CHARS:
        i += 1
    if i >= n:
        raise ValueError("Unexpected EOF")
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
                raise ValueError("Expected JSON key")
            key, i = _json.scanstring(s, i + 1, True)
            while i < n and s[i] in _WS_CHARS:
                i += 1
            if i >= n or s[i] != ":":
                raise ValueError("Expected ':'")
            val, i = _fast_parse_json(s, i + 1, n, depth + 1)
            obj[key] = val
            while i < n and s[i] in _WS_CHARS:
                i += 1
            if i < n and s[i] == ",":
                i += 1
                while i < n and s[i] in _WS_CHARS:
                    i += 1
                if i >= n or s[i] == "}":
                    raise ValueError("Trailing comma")
                continue
            if i < n and s[i] == "}":
                return obj, i + 1
            raise ValueError("Expected ',' or '}'")
        raise ValueError("Unterminated object")
    if ch == "[":
        i += 1
        arr: list[object] = []
        while i < n and s[i] in _WS_CHARS:
            i += 1
        if i < n and s[i] == "]":
            return arr, i + 1
        while i < n:
            val, i = _fast_parse_json(s, i, n, depth + 1)
            arr.append(val)
            while i < n and s[i] in _WS_CHARS:
                i += 1
            if i < n and s[i] == ",":
                i += 1
                while i < n and s[i] in _WS_CHARS:
                    i += 1
                if i >= n or s[i] == "]":
                    raise ValueError("Trailing comma")
                continue
            if i < n and s[i] == "]":
                return arr, i + 1
            raise ValueError("Expected ',' or ']'")
        raise ValueError("Unterminated array")
    if ch == "t" and s.startswith("true", i):
        return True, i + 4
    if ch == "f" and s.startswith("false", i):
        return False, i + 5
    if ch == "n" and s.startswith("null", i):
        return None, i + 4
    if ch == "-" or ch in _NUM_CHARS:
        j = i + (1 if s[i] == "-" else 0)
        if j >= n or s[j] not in _NUM_CHARS:
            raise ValueError("Invalid number")
        if s[j] == "0":
            j += 1
            if j < n and s[j] in _NUM_CHARS:
                raise ValueError("Leading zero")
        else:
            while j < n and s[j] in _NUM_CHARS:
                j += 1
        if j < n and s[j] in ".eE":
            import json

            raise ValueError("Float requires stdlib fallback")
        return int(s[i:j]), j
    raise ValueError("Invalid JSON token")


def _loads_receipt_line(raw_str: str) -> object:
    if not raw_str or raw_str[0] == "\ufeff":
        import json

        return json.loads(raw_str)
    n = len(raw_str)
    val, idx = _fast_parse_json(raw_str, 0, n, 0)
    while idx < n and raw_str[idx] in _WS_CHARS:
        idx += 1
    if idx != n:
        raise ValueError("Trailing JSON characters")
    return val


def _read_tail_chain_state_from_handle(fh) -> tuple[int, str]:
    """Read `(last_seq, last_receipt_sha256)` from an open binary file handle; raise ValueError if corrupt."""
    fh.seek(0, os.SEEK_END)
    size = fh.tell()
    if size == 0:
        return 0, GENESIS_PREV_HASH

    window = min(size, 65536)
    fh.seek(size - window)
    tail = fh.read(window)

    stripped = tail.rstrip(b"\r\n")
    if not stripped:
        raise ValueError("audit log contains whitespace-only bytes without valid receipts")
    nl_idx = stripped.rfind(b"\n")
    last_line_bytes = stripped[nl_idx + 1 :] if nl_idx >= 0 else stripped
    if nl_idx < 0 and size > window:
        raise ValueError("audit log tail record exceeds 64 KB maximum receipt size")

    try:
        decoded_line = last_line_bytes.decode("utf-8")
        try:
            parsed = _loads_receipt_line(decoded_line)
        except ValueError as fast_exc:
            if "Float requires stdlib fallback" in str(fast_exc):
                import json

                parsed = json.loads(decoded_line)
            else:
                raise
    except Exception as exc:
        raise ValueError(f"audit receipt chain tail is not valid JSON ({exc})") from exc
    if not isinstance(parsed, dict):
        raise ValueError("audit receipt chain tail is not a JSON object")
    seq = parsed.get("seq")
    r_hash = parsed.get("receipt_sha256")
    if type(seq) is not int or seq < 1 or not _is_hex(r_hash, 64):
        raise ValueError("audit receipt chain tail is missing valid seq or receipt_sha256")
    expected_r_hash = compute_receipt_sha256(parsed)
    if expected_r_hash != r_hash:
        raise ValueError("audit receipt chain tail failed SHA-256 integrity check")
    return seq, str(r_hash)


def _load_signing_key(log_dir: str, explicit_key_path=None) -> tuple[StdlibEd25519PrivateKey, str] | None:
    sk_path = os.path.realpath(os.fspath(explicit_key_path)) if explicit_key_path is not None else os.path.join(log_dir, SIGNING_KEY_FILENAME)
    if not os.path.isfile(sk_path):
        return None
    with open(sk_path, "r", encoding="utf-8") as fh:
        raw_text = fh.read(256).strip().lower()
    parts = raw_text.split(":")
    if len(parts) == 3 and _is_hex(parts[0], 64) and _is_hex(parts[1], 64) and _is_hex(parts[2], 16):
        pub_raw = bytes.fromhex(parts[1])
        if pubkey_fingerprint(pub_raw) != parts[2]:
            raise ValueError("receipt_signing.key fingerprint does not match embedded public key")
        priv = StdlibEd25519PrivateKey.from_private_bytes(bytes.fromhex(parts[0]), pub_bytes=pub_raw)
        return priv, parts[2]
    if len(parts) == 1 and _is_hex(parts[0], 64):
        priv = StdlibEd25519PrivateKey.from_private_bytes(bytes.fromhex(parts[0]))
        kid = pubkey_fingerprint(priv.public_key().public_bytes_raw())
        return priv, kid
    raise ValueError("receipt_signing.key is malformed")


def append_signed_chained_receipt(
    audit_log_path,
    base_record: dict[str, object],
    *,
    signing_key_path=None,
) -> dict[str, object]:
    """Append one hash-chained (and Ed25519-signed when key exists) receipt using a single open handle."""
    log_file = os.path.realpath(os.fspath(audit_log_path))
    if os.path.isdir(log_file):
        raise IsADirectoryError(f"{log_file} is a directory")
    log_dir = os.path.dirname(log_file)
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)

    sk_pair = _load_signing_key(log_dir, explicit_key_path=signing_key_path)
    with open(log_file, "a+b") as fh:
        prev_seq, prev_hash = _read_tail_chain_state_from_handle(fh)
        rec = dict(base_record)
        rec["seq"] = prev_seq + 1
        rec["prev_receipt_sha256"] = prev_hash
        rec["receipt_key_id"] = sk_pair[1] if sk_pair is not None else None

        r_sha = compute_receipt_sha256(rec)
        rec["receipt_sha256"] = r_sha

        if sk_pair is not None:
            sig = sk_pair[0].sign(RECEIPT_SIG_DOMAIN + bytes.fromhex(r_sha))
            rec["receipt_sig_b64"] = binascii.b2a_base64(sig, newline=False).decode("ascii")
        else:
            rec["receipt_sig_b64"] = None

        line_bytes = (_encode_canonical_node(rec) + "\n").encode("ascii")
        fh.seek(0, os.SEEK_END)
        fh.write(line_bytes)
    return rec


def _resolve_verify_pubkey(target_dir: str, public_key=None) -> tuple[StdlibEd25519PublicKey | None, str | None]:
    if isinstance(public_key, StdlibEd25519PublicKey):
        raw = public_key.public_bytes_raw()
        return public_key, pubkey_fingerprint(raw)
    if isinstance(public_key, (bytes, bytearray)):
        pk = StdlibEd25519PublicKey.from_public_bytes(bytes(public_key))
        return pk, pubkey_fingerprint(bytes(public_key))
    if isinstance(public_key, str):
        s = public_key.strip()
        if os.path.isfile(s):
            with open(s, "r", encoding="utf-8") as fh:
                s = fh.read().strip()
        if ":" in s:
            _, s = s.split(":", 1)
        s_low = s.strip().lower()
        if _is_hex(s_low, 64):
            raw = bytes.fromhex(s_low)
            return StdlibEd25519PublicKey.from_public_bytes(raw), pubkey_fingerprint(raw)
        raw = binascii.a2b_base64(s.strip())
        return StdlibEd25519PublicKey.from_public_bytes(raw), pubkey_fingerprint(raw)
    if public_key is not None and hasattr(public_key, "public_bytes_raw"):
        raw = bytes(public_key.public_bytes_raw())
        return StdlibEd25519PublicKey.from_public_bytes(raw), pubkey_fingerprint(raw)

    pk_file = os.path.join(target_dir, VERIFY_PUB_FILENAME)
    if os.path.isfile(pk_file):
        with open(pk_file, "r", encoding="utf-8") as fh:
            content = fh.read().strip()
        if ":" in content:
            declared_kid, hex_part = content.split(":", 1)
        else:
            declared_kid, hex_part = "", content
        hex_low = hex_part.strip().lower()
        if not _is_hex(hex_low, 64):
            raise ValueError(f"Malformed {VERIFY_PUB_FILENAME}")
        raw = bytes.fromhex(hex_low)
        computed_kid = pubkey_fingerprint(raw)
        if declared_kid and declared_kid != computed_kid:
            raise ValueError(f"Key fingerprint mismatch in {VERIFY_PUB_FILENAME}")
        return StdlibEd25519PublicKey.from_public_bytes(raw), computed_kid
    return None, None


def verify_receipt_chain(
    audit_path_or_dir,
    *,
    public_key=None,
    require_signatures: bool = True,
) -> dict[str, object]:
    """Verify hash-chain continuity and Ed25519 signatures across `security_events.jsonl`."""
    import json

    target = os.path.realpath(os.fspath(audit_path_or_dir))
    if os.path.isdir(target):
        log_dir = target
        log_file = os.path.join(target, "security_events.jsonl")
    else:
        log_file = target
        log_dir = os.path.dirname(log_file)

    if not os.path.isfile(log_file):
        return {
            "ok": False,
            "verified_count": 0,
            "signed_count": 0,
            "head_receipt_sha256": None,
            "receipt_key_id": None,
            "error_line": 0,
            "error": f"receipt log not found: {log_file}",
        }

    try:
        pub, expected_kid = _resolve_verify_pubkey(log_dir, public_key=public_key)
    except Exception as exc:
        return {
            "ok": False,
            "verified_count": 0,
            "signed_count": 0,
            "head_receipt_sha256": None,
            "receipt_key_id": None,
            "error_line": 0,
            "error": f"invalid verification public key: {exc}",
        }

    if require_signatures and pub is None:
        return {
            "ok": False,
            "verified_count": 0,
            "signed_count": 0,
            "head_receipt_sha256": None,
            "receipt_key_id": None,
            "error_line": 0,
            "error": "signature verification required, but no receipt_verify.pub or public_key provided",
        }

    expected_seq = 1
    expected_prev = GENESIS_PREV_HASH
    signed_count = 0

    with open(log_file, "r", encoding="utf-8") as fh:
        lines = fh.read().splitlines()

    if not lines:
        return {
            "ok": False,
            "verified_count": 0,
            "signed_count": 0,
            "head_receipt_sha256": None,
            "receipt_key_id": expected_kid,
            "error_line": 0,
            "error": "receipt log is empty",
        }

    for line_no, raw_line in enumerate(lines, 1):
        if not raw_line.strip():
            return {
                "ok": False,
                "verified_count": expected_seq - 1,
                "signed_count": signed_count,
                "head_receipt_sha256": expected_prev if expected_seq > 1 else None,
                "receipt_key_id": expected_kid,
                "error_line": line_no,
                "error": "blank line in receipt log",
            }
        try:
            rec = json.loads(raw_line)
        except Exception as exc:
            return {
                "ok": False,
                "verified_count": expected_seq - 1,
                "signed_count": signed_count,
                "head_receipt_sha256": expected_prev if expected_seq > 1 else None,
                "receipt_key_id": expected_kid,
                "error_line": line_no,
                "error": f"corrupt JSON on line {line_no}: {exc}",
            }
        if not isinstance(rec, dict):
            return {
                "ok": False,
                "verified_count": expected_seq - 1,
                "signed_count": signed_count,
                "head_receipt_sha256": expected_prev if expected_seq > 1 else None,
                "receipt_key_id": expected_kid,
                "error_line": line_no,
                "error": f"non-object JSON on line {line_no}",
            }
        if rec.get("seq") != expected_seq:
            return {
                "ok": False,
                "verified_count": expected_seq - 1,
                "signed_count": signed_count,
                "head_receipt_sha256": expected_prev if expected_seq > 1 else None,
                "receipt_key_id": expected_kid,
                "error_line": line_no,
                "error": f"sequence gap or reorder on line {line_no}: expected seq={expected_seq}, got {rec.get('seq')!r}",
            }
        if rec.get("prev_receipt_sha256") != expected_prev:
            return {
                "ok": False,
                "verified_count": expected_seq - 1,
                "signed_count": signed_count,
                "head_receipt_sha256": expected_prev if expected_seq > 1 else None,
                "receipt_key_id": expected_kid,
                "error_line": line_no,
                "error": f"broken prev_receipt_sha256 link on line {line_no}",
            }
        claimed_sha = rec.get("receipt_sha256")
        if not _is_hex(claimed_sha, 64):
            return {
                "ok": False,
                "verified_count": expected_seq - 1,
                "signed_count": signed_count,
                "head_receipt_sha256": expected_prev if expected_seq > 1 else None,
                "receipt_key_id": expected_kid,
                "error_line": line_no,
                "error": f"missing or non-hex receipt_sha256 on line {line_no}",
            }
        actual_sha = compute_receipt_sha256(rec)
        if actual_sha != claimed_sha:
            return {
                "ok": False,
                "verified_count": expected_seq - 1,
                "signed_count": signed_count,
                "head_receipt_sha256": expected_prev if expected_seq > 1 else None,
                "receipt_key_id": expected_kid,
                "error_line": line_no,
                "error": f"receipt_sha256 mismatch on line {line_no} (tampered field)",
            }

        sig_b64 = rec.get("receipt_sig_b64")
        rec_kid = rec.get("receipt_key_id")
        if sig_b64 is None:
            if require_signatures:
                return {
                    "ok": False,
                    "verified_count": expected_seq - 1,
                    "signed_count": signed_count,
                    "head_receipt_sha256": expected_prev if expected_seq > 1 else None,
                    "receipt_key_id": expected_kid,
                    "error_line": line_no,
                    "error": f"unsigned receipt on line {line_no}",
                }
        else:
            if pub is None:
                return {
                    "ok": False,
                    "verified_count": expected_seq - 1,
                    "signed_count": signed_count,
                    "head_receipt_sha256": expected_prev if expected_seq > 1 else None,
                    "receipt_key_id": expected_kid,
                    "error_line": line_no,
                    "error": f"signed receipt on line {line_no} but no verification public key supplied",
                }
            if expected_kid and rec_kid != expected_kid:
                return {
                    "ok": False,
                    "verified_count": expected_seq - 1,
                    "signed_count": signed_count,
                    "head_receipt_sha256": expected_prev if expected_seq > 1 else None,
                    "receipt_key_id": expected_kid,
                    "error_line": line_no,
                    "error": f"receipt_key_id mismatch on line {line_no}: expected {expected_kid!r}, got {rec_kid!r}",
                }
            try:
                raw_sig = binascii.a2b_base64(str(sig_b64))
                pub.verify(raw_sig, RECEIPT_SIG_DOMAIN + bytes.fromhex(str(claimed_sha)))
            except (InvalidEd25519Signature, ValueError, TypeError, binascii.Error) as exc:
                return {
                    "ok": False,
                    "verified_count": expected_seq - 1,
                    "signed_count": signed_count,
                    "head_receipt_sha256": expected_prev if expected_seq > 1 else None,
                    "receipt_key_id": expected_kid,
                    "error_line": line_no,
                    "error": f"Ed25519 signature verification failed on line {line_no}: {exc}",
                }
            signed_count += 1

        expected_prev = str(claimed_sha)
        expected_seq += 1

    return {
        "ok": True,
        "verified_count": expected_seq - 1,
        "signed_count": signed_count,
        "head_receipt_sha256": expected_prev,
        "receipt_key_id": expected_kid,
        "error_line": None,
        "error": None,
    }
