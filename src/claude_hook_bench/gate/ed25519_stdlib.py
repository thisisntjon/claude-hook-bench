"""Pure-Python standard-library RFC 8032 Ed25519 signing and verification.

Zero external dependencies; compatible with `python -S` (uses built-in `_sha512`
with `hashlib` fallback and CPython arbitrary-precision integer arithmetic).
"""
import os

try:
    from _sha512 import sha512 as _sha512_new
except ImportError:  # pragma: no cover
    from hashlib import sha512 as _sha512_new

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_TWO_D = (2 * _D) % _P
_I = pow(2, (_P - 1) // 4, _P)

_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
# Extended twisted Edwards coordinates: (X, Y, Z, T) with x = X/Z, y = Y/Z, x*y = T/Z
_B_EXT = (_BX, _BY, 1, (_BX * _BY) % _P)
_NEUTRAL_EXT = (0, 1, 1, 0)


class InvalidEd25519Signature(ValueError):
    """Raised when an RFC 8032 Ed25519 signature or public key fails validation."""


def _sha512(data: bytes) -> bytes:
    return _sha512_new(data).digest()


def _point_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * _TWO_D * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return (e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P


def _point_double(p: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, _ = p
    a = (x1 * x1) % _P
    b = (y1 * y1) % _P
    c = (2 * z1 * z1) % _P
    h = (a + b) % _P
    x_plus_y = (x1 + y1) % _P
    e = (h - (x_plus_y * x_plus_y) % _P) % _P
    g = (a - b) % _P
    f = (c + g) % _P
    return (e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P


def _scalar_mult(k: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    res = _NEUTRAL_EXT
    addend = pt
    while k > 0:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_double(addend)
        k >>= 1
    return res


# Lazy 4-bit window table for basepoint B (accelerates keygen/sign/verify ~2.5x, zero import-time cost)
_B_WIN16: list[tuple[int, int, int, int]] | None = None


def _scalar_mult_base(k: int) -> tuple[int, int, int, int]:
    global _B_WIN16
    if _B_WIN16 is None:
        tbl = [_NEUTRAL_EXT] * 16
        cur = _NEUTRAL_EXT
        for idx in range(1, 16):
            cur = _point_add(cur, _B_EXT)
            tbl[idx] = cur
        _B_WIN16 = tbl
    tbl = _B_WIN16
    if k == 0:
        return _NEUTRAL_EXT
    nibbles: list[int] = []
    val = k
    while val > 0:
        nibbles.append(val & 0xF)
        val >>= 4
    res = tbl[nibbles[-1]]
    for nib in reversed(nibbles[:-1]):
        res = _point_double(_point_double(_point_double(_point_double(res))))
        if nib:
            res = _point_add(res, tbl[nib])
    return res


def _encode_point(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    z_inv = pow(z, _P - 2, _P)
    px = (x * z_inv) % _P
    py = (y * z_inv) % _P
    enc = py | ((px & 1) << 255)
    return enc.to_bytes(32, "little")


def _decode_point(raw: bytes) -> tuple[int, int, int, int]:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 32:
        raise InvalidEd25519Signature("Ed25519 point must be 32 bytes")
    n = int.from_bytes(raw, "little")
    y = n & ((1 << 255) - 1)
    x_sign = (n >> 255) & 1
    if y >= _P:
        raise InvalidEd25519Signature("Non-canonical Ed25519 y coordinate")
    y2 = (y * y) % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    v3 = (v * v * v) % _P
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow(u * v7, (_P - 5) // 8, _P)) % _P
    vx2 = (v * x * x) % _P
    if vx2 == u:
        pass
    elif vx2 == (-u) % _P:
        x = (x * _I) % _P
    else:
        raise InvalidEd25519Signature("Point does not lie on Ed25519 curve")
    if x == 0 and x_sign == 1:
        raise InvalidEd25519Signature("Invalid sign bit for x=0")
    if (x & 1) != x_sign:
        x = _P - x
    return x, y, 1, (x * y) % _P


def _clamp_scalar_and_prefix(seed32: bytes) -> tuple[int, bytes]:
    h = bytearray(_sha512(seed32))
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    s = int.from_bytes(h[:32], "little")
    return s, bytes(h[32:])


class StdlibEd25519PublicKey:
    """RFC 8032 Ed25519 public key backed purely by Python standard library."""

    __slots__ = ("_raw", "_point")

    def __init__(self, raw32: bytes, _predecoded: tuple[int, int, int, int] | None = None) -> None:
        if not isinstance(raw32, (bytes, bytearray)) or len(raw32) != 32:
            raise ValueError("Ed25519 public key must be 32 bytes")
        b = bytes(raw32)
        pt = _predecoded if _predecoded is not None else _decode_point(b)
        # Reject all 8 small-order torsion public keys ([8]A == neutral (0, 1)) to block trivial (R=O, S=0) forgery
        eight_a = _point_double(_point_double(_point_double(pt)))
        if (eight_a[0] % _P) == 0 and (eight_a[1] - eight_a[2]) % _P == 0:
            raise InvalidEd25519Signature("Small-order Ed25519 public key rejected")
        self._raw = b
        self._point = pt

    @classmethod
    def from_public_bytes(cls, data: bytes) -> "StdlibEd25519PublicKey":
        return cls(data)

    def public_bytes_raw(self) -> bytes:
        return self._raw

    def verify(self, signature: bytes, data: bytes) -> None:
        if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
            raise InvalidEd25519Signature("Ed25519 signature must be 64 bytes")
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("Message data must be bytes")
        r_bytes = bytes(signature[:32])
        s_int = int.from_bytes(signature[32:], "little")
        if s_int >= _L:
            raise InvalidEd25519Signature("Non-canonical Ed25519 signature scalar S >= L")
        r_pt = _decode_point(r_bytes)
        k_int = int.from_bytes(_sha512(r_bytes + self._raw + bytes(data)), "little") % _L
        # Cofactorless check [S]B == R + [k]A (and canonical re-encoding check)
        lhs = _scalar_mult_base(s_int)
        rhs = _point_add(r_pt, _scalar_mult(k_int, self._point))
        if _encode_point(lhs) != _encode_point(rhs):
            raise InvalidEd25519Signature("Ed25519 signature verification failed")


class StdlibEd25519PrivateKey:
    """RFC 8032 Ed25519 private key backed purely by Python standard library."""

    __slots__ = ("_seed", "_scalar", "_prefix", "_pub_point", "_pub_bytes")

    def __init__(self, seed32: bytes, *, _pub_bytes: bytes | None = None) -> None:
        if not isinstance(seed32, (bytes, bytearray)) or len(seed32) != 32:
            raise ValueError("Ed25519 private key seed must be 32 bytes")
        b = bytes(seed32)
        scalar, prefix = _clamp_scalar_and_prefix(b)
        self._seed = b
        self._scalar = scalar
        self._prefix = prefix
        if _pub_bytes is not None and len(_pub_bytes) == 32:
            self._pub_point = None
            self._pub_bytes = bytes(_pub_bytes)
        else:
            pub_pt = _scalar_mult_base(scalar)
            self._pub_point = pub_pt
            self._pub_bytes = _encode_point(pub_pt)

    @classmethod
    def generate(cls) -> "StdlibEd25519PrivateKey":
        return cls(os.urandom(32))

    @classmethod
    def from_private_bytes(cls, data: bytes, *, pub_bytes: bytes | None = None) -> "StdlibEd25519PrivateKey":
        return cls(data, _pub_bytes=pub_bytes)

    def private_bytes_raw(self) -> bytes:
        return self._seed

    def public_key(self) -> StdlibEd25519PublicKey:
        if self._pub_point is None:
            self._pub_point = _decode_point(self._pub_bytes)
        return StdlibEd25519PublicKey(self._pub_bytes, _predecoded=self._pub_point)

    def sign(self, data: bytes) -> bytes:
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("Message data must be bytes")
        msg = bytes(data)
        r_int = int.from_bytes(_sha512(self._prefix + msg), "little") % _L
        r_bytes = _encode_point(_scalar_mult_base(r_int))
        k_int = int.from_bytes(_sha512(r_bytes + self._pub_bytes + msg), "little") % _L
        s_int = (r_int + k_int * self._scalar) % _L
        return r_bytes + s_int.to_bytes(32, "little")
