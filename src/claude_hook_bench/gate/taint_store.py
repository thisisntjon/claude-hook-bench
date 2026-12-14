"""Stdlib SQLite WAL session-taint, document-trust, and single-use nonce store.

Design invariants:
1. Every connection sets `PRAGMA journal_mode=WAL` (on writes) and `PRAGMA busy_timeout=5000`
   so concurrent multi-agent hook invocations do not fail on transient write locks.
2. Deleting or truncating the SQLite database file does NOT clear session taint
   (`RT5-3`): a missing store or one without `taint_store_meta(id=1)` reports every
   session as tainted with `STORE_UNINITIALIZED`, and `taint_session()` never writes
   the `taint_store_meta` row implicitly. Only explicit `init_taint_store()` creates
   a clean store marker.
"""
import _json
import _sqlite3
import os
import time

try:
    from _sha256 import sha256 as _sha256_new
except ImportError:  # pragma: no cover
    from hashlib import sha256 as _sha256_new

STORE_UNINITIALIZED = "taint-store-uninitialized"

APPROVED_TRUST_STATES = frozenset({"approved_for_read", "approved_for_bounded_execution"})

_WS_CHARS = " \t\n\r"


def _utc_now_iso() -> str:
    ns = time.time_ns()
    sec, us = divmod(ns // 1000, 1_000_000)
    y, mo, d, hh, mm, ss, _, _, _ = time.gmtime(sec)
    return f"{y:04d}-{mo:02d}-{d:02d}T{hh:02d}:{mm:02d}:{ss:02d}.{us:06d}+00:00"


def _real_str(path) -> str:
    return os.path.realpath(os.fspath(path))


def _ensure_parent_dir(file_path: str) -> None:
    parent = os.path.dirname(file_path)
    if parent:
        os.makedirs(parent, exist_ok=True)


def _dumps_str_list(items: list[str]) -> str:
    if not items:
        return "[]"
    enc = _json.encode_basestring_ascii
    return "[" + ", ".join(enc(s) for s in items) + "]"


def _loads_str_list(raw: str) -> list[str]:
    if not raw or raw == "[]":
        return []
    n = len(raw)
    i = 0
    while i < n and raw[i] in _WS_CHARS:
        i += 1
    if i >= n or raw[i] != "[":
        import json

        return list(json.loads(raw))
    i += 1
    out: list[str] = []
    scan = _json.scanstring
    while i < n and raw[i] in _WS_CHARS:
        i += 1
    if i < n and raw[i] == "]":
        i += 1
        while i < n and raw[i] in _WS_CHARS:
            i += 1
        if i == n:
            return out
    else:
        while i < n:
            if raw[i] != '"':
                import json

                return list(json.loads(raw))
            val, i = scan(raw, i + 1, True)
            out.append(val)
            while i < n and raw[i] in _WS_CHARS:
                i += 1
            if i < n and raw[i] == ",":
                i += 1
                while i < n and raw[i] in _WS_CHARS:
                    i += 1
                continue
            if i < n and raw[i] == "]":
                i += 1
                while i < n and raw[i] in _WS_CHARS:
                    i += 1
                if i == n:
                    return out
            break
    import json

    return list(json.loads(raw))


def _connect(db_file: str, *, write: bool = False) -> _sqlite3.Connection:
    conn = _sqlite3.connect(db_file, timeout=5.0)
    if write:
        conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def _init_meta_table(conn: _sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS taint_store_meta (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            initialized_at TEXT NOT NULL
        )
        """
    )


def _init_taint_table(conn: _sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS session_taint (
            session_id TEXT PRIMARY KEY,
            tainted INTEGER NOT NULL,
            sources_json TEXT NOT NULL,
            reasons_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )


def _init_nonce_table(conn: _sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS consumed_nonces (
            nonce TEXT PRIMARY KEY,
            grant_id TEXT NOT NULL,
            consumed_at TEXT NOT NULL
        )
        """
    )


def _init_trust_table(conn: _sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS document_trust (
            path_key TEXT PRIMARY KEY,
            doc_id TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            trust_state TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )


def _has_init_marker(conn: _sqlite3.Connection) -> bool:
    table_row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'taint_store_meta'"
    ).fetchone()
    if table_row is None:
        return False
    return conn.execute("SELECT 1 FROM taint_store_meta WHERE id = 1").fetchone() is not None


def init_taint_store(db_path) -> str:
    """Explicitly initialize the WAL taint store and return its ISO-8601 timestamp."""
    db_file = _real_str(db_path)
    _ensure_parent_dir(db_file)
    now_iso = _utc_now_iso()
    conn = _connect(db_file, write=True)
    try:
        _init_meta_table(conn)
        _init_taint_table(conn)
        _init_nonce_table(conn)
        _init_trust_table(conn)
        conn.execute(
            "INSERT OR IGNORE INTO taint_store_meta (id, initialized_at) VALUES (1, ?)",
            (now_iso,),
        )
        conn.commit()
        row = conn.execute("SELECT initialized_at FROM taint_store_meta WHERE id = 1").fetchone()
        initialized_ts = str(row[0])
    finally:
        conn.close()
    if __package__:
        from .receipts import ensure_receipt_keypair
    else:  # pragma: no cover
        from receipts import ensure_receipt_keypair  # type: ignore[no-redef]
    ensure_receipt_keypair(os.path.dirname(db_file) or ".")
    return initialized_ts


def is_taint_store_initialized(db_path) -> bool:
    """Return True only if `db_path` exists and carries the explicit init marker."""
    db_file = _real_str(db_path)
    if not os.path.isfile(db_file):
        return False
    try:
        conn = _connect(db_file)
        try:
            return _has_init_marker(conn)
        finally:
            conn.close()
    except _sqlite3.Error:
        return False


def taint_session(
    db_path,
    session_id: str,
    source_fingerprint: str,
    reason: str,
) -> dict[str, object]:
    """Persistently mark `session_id` as tainted without creating `taint_store_meta`."""
    db_file = _real_str(db_path)
    _ensure_parent_dir(db_file)
    now_iso = _utc_now_iso()
    conn = _connect(db_file, write=True)
    try:
        _init_taint_table(conn)
        row = conn.execute(
            "SELECT tainted, sources_json, reasons_json FROM session_taint WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        already_tainted = bool(row and row[0])
        sources = _loads_str_list(row[1]) if row else []
        reasons = _loads_str_list(row[2]) if row else []
        changed = not already_tainted
        if source_fingerprint and source_fingerprint not in sources:
            sources.append(source_fingerprint)
            changed = True
        if reason and reason not in reasons:
            reasons.append(reason)
            changed = True
        if changed:
            conn.execute(
                """
                INSERT INTO session_taint (session_id, tainted, sources_json, reasons_json, updated_at)
                VALUES (?, 1, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    tainted = 1,
                    sources_json = excluded.sources_json,
                    reasons_json = excluded.reasons_json,
                    updated_at = excluded.updated_at
                """,
                (session_id, _dumps_str_list(sources), _dumps_str_list(reasons), now_iso),
            )
            conn.commit()
    finally:
        conn.close()
    return {"session_id": session_id, "tainted": True, "sources": sources, "reasons": reasons}


def get_session_taint(db_path, session_id: str) -> tuple[bool, list[str]]:
    """Return `(is_tainted, input_fingerprints)` in a single SQLite connection. Missing/deleted DB fails closed."""
    db_file = _real_str(db_path)
    if not os.path.isfile(db_file):
        return True, [STORE_UNINITIALIZED]
    try:
        conn = _connect(db_file)
    except _sqlite3.Error:
        return True, [STORE_UNINITIALIZED]
    try:
        try:
            if not _has_init_marker(conn):
                return True, [STORE_UNINITIALIZED]
        except _sqlite3.Error:
            return True, [STORE_UNINITIALIZED]
        try:
            row = conn.execute(
                "SELECT tainted, sources_json FROM session_taint WHERE session_id = ?",
                (session_id,),
            ).fetchone()
        except _sqlite3.OperationalError as exc:
            if "no such table" in str(exc).lower():
                return False, []
            raise
        if row is None:
            return False, []
        return bool(row[0]), _loads_str_list(row[1])
    finally:
        conn.close()


def consume_nonce_atomic(db_path, nonce: str, grant_id: str, consumed_at_iso: str) -> bool:
    """Atomically record a grant nonce; returns False on replay or uninitialized store."""
    db_file = _real_str(db_path)
    if not os.path.isfile(db_file):
        return False
    conn = _connect(db_file, write=True)
    try:
        try:
            if not _has_init_marker(conn):
                return False
        except _sqlite3.Error:
            return False
        _init_nonce_table(conn)
        try:
            conn.execute(
                "INSERT INTO consumed_nonces (nonce, grant_id, consumed_at) VALUES (?, ?, ?)",
                (nonce, grant_id, consumed_at_iso),
            )
            conn.commit()
            return True
        except _sqlite3.IntegrityError:
            return False
    finally:
        conn.close()


def _sha256_file(file_path: str) -> str:
    h = _sha256_new()
    with open(file_path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def register_document_trust(
    db_path,
    doc_id: str,
    file_path,
    trust_state: str = "approved_for_read",
) -> dict[str, str]:
    """Register a SHA-256 pinned document trust entry in SQLite."""
    p = _real_str(file_path)
    digest = _sha256_file(p)
    now_iso = _utc_now_iso()
    db_file = _real_str(db_path)
    _ensure_parent_dir(db_file)
    conn = _connect(db_file, write=True)
    try:
        _init_trust_table(conn)
        conn.execute(
            """
            INSERT INTO document_trust (path_key, doc_id, sha256, trust_state, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(path_key) DO UPDATE SET
                doc_id = excluded.doc_id,
                sha256 = excluded.sha256,
                trust_state = excluded.trust_state,
                updated_at = excluded.updated_at
            """,
            (p.lower(), doc_id, digest, trust_state, now_iso),
        )
        conn.commit()
    finally:
        conn.close()
    return {"doc_id": doc_id, "path": p, "sha256": digest, "trust_state": trust_state}


def evaluate_document_trust(db_path, file_path) -> tuple[str, str]:
    """Return `(trust_state, sha256)` for `file_path`, transitioning drifted files to `stale`."""
    p = _real_str(file_path)
    current_sha = _sha256_file(p)
    db_file = _real_str(db_path)
    if not os.path.isfile(db_file):
        return "quarantined", current_sha
    conn = _connect(db_file)
    try:
        _init_trust_table(conn)
        row = conn.execute(
            "SELECT sha256, trust_state FROM document_trust WHERE path_key = ?",
            (p.lower(),),
        ).fetchone()
        if row is None:
            return "quarantined", current_sha
        recorded_sha, state_str = str(row[0]), str(row[1])
        if recorded_sha != current_sha and state_str in ("inspected", *APPROVED_TRUST_STATES):
            now_iso = _utc_now_iso()
            conn.execute(
                "UPDATE document_trust SET trust_state = 'stale', updated_at = ? WHERE path_key = ?",
                (now_iso, p.lower()),
            )
            conn.commit()
            return "stale", current_sha
        return state_str, current_sha
    finally:
        conn.close()
