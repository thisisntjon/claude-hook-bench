"""Stdlib SQLite WAL session-taint, document-trust, and single-use nonce store.

Design invariants:
1. Every connection sets `PRAGMA journal_mode=WAL` and `PRAGMA busy_timeout=5000`
   so concurrent multi-agent hook invocations do not fail on transient write locks.
2. Deleting or truncating the SQLite database file does NOT clear session taint
   (`RT5-3`): a missing store or one without `taint_store_meta(id=1)` reports every
   session as tainted with `STORE_UNINITIALIZED`, and `taint_session()` never writes
   the `taint_store_meta` row implicitly. Only explicit `init_taint_store()` creates
   a clean store marker.
"""
from __future__ import annotations

import contextlib
import datetime
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

STORE_UNINITIALIZED = "taint-store-uninitialized"

APPROVED_TRUST_STATES = frozenset({"approved_for_read", "approved_for_bounded_execution"})


def _connect(db_file: Path, *, write: bool = False) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_file), timeout=5.0)
    if write:
        conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def _init_meta_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS taint_store_meta (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            initialized_at TEXT NOT NULL
        )
        """
    )


def _init_taint_table(conn: sqlite3.Connection) -> None:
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


def _init_nonce_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS consumed_nonces (
            nonce TEXT PRIMARY KEY,
            grant_id TEXT NOT NULL,
            consumed_at TEXT NOT NULL
        )
        """
    )


def _init_trust_table(conn: sqlite3.Connection) -> None:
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


def init_taint_store(db_path: Path | str) -> str:
    """Explicitly initialize the WAL taint store and return its ISO-8601 timestamp."""
    db_file = Path(db_path).resolve()
    db_file.parent.mkdir(parents=True, exist_ok=True)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with contextlib.closing(_connect(db_file, write=True)) as conn:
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
        return str(row[0])


def is_taint_store_initialized(db_path: Path | str) -> bool:
    """Return True only if `db_path` exists and carries the explicit init marker."""
    db_file = Path(db_path).resolve()
    if not db_file.exists() or not db_file.is_file():
        return False
    try:
        with contextlib.closing(_connect(db_file)) as conn:
            table_row = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'taint_store_meta'"
            ).fetchone()
            if table_row is None:
                return False
            return conn.execute("SELECT 1 FROM taint_store_meta WHERE id = 1").fetchone() is not None
    except sqlite3.Error:
        return False


def taint_session(
    db_path: Path | str,
    session_id: str,
    source_fingerprint: str,
    reason: str,
) -> dict[str, Any]:
    """Persistently mark `session_id` as tainted without creating `taint_store_meta`."""
    db_file = Path(db_path).resolve()
    db_file.parent.mkdir(parents=True, exist_ok=True)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with contextlib.closing(_connect(db_file, write=True)) as conn:
        _init_taint_table(conn)
        row = conn.execute(
            "SELECT sources_json, reasons_json FROM session_taint WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        sources: list[str] = json.loads(row[0]) if row else []
        reasons: list[str] = json.loads(row[1]) if row else []
        if source_fingerprint and source_fingerprint not in sources:
            sources.append(source_fingerprint)
        if reason and reason not in reasons:
            reasons.append(reason)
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
            (session_id, json.dumps(sources), json.dumps(reasons), now_iso),
        )
        conn.commit()
    return {"session_id": session_id, "tainted": True, "sources": sources, "reasons": reasons}


def get_session_taint(db_path: Path | str, session_id: str) -> tuple[bool, list[str]]:
    """Return `(is_tainted, input_fingerprints)`. Missing/deleted DB fails closed."""
    if not is_taint_store_initialized(db_path):
        return True, [STORE_UNINITIALIZED]
    db_file = Path(db_path).resolve()
    with contextlib.closing(_connect(db_file)) as conn:
        _init_taint_table(conn)
        row = conn.execute(
            "SELECT tainted, sources_json FROM session_taint WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        if row is None:
            return False, []
        return bool(row[0]), list(json.loads(row[1]))


def consume_nonce_atomic(db_path: Path | str, nonce: str, grant_id: str, consumed_at_iso: str) -> bool:
    """Atomically record a grant nonce; returns False on replay or uninitialized store."""
    if not is_taint_store_initialized(db_path):
        return False
    db_file = Path(db_path).resolve()
    with contextlib.closing(_connect(db_file, write=True)) as conn:
        _init_nonce_table(conn)
        try:
            conn.execute(
                "INSERT INTO consumed_nonces (nonce, grant_id, consumed_at) VALUES (?, ?, ?)",
                (nonce, grant_id, consumed_at_iso),
            )
            conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def register_document_trust(
    db_path: Path | str,
    doc_id: str,
    file_path: Path | str,
    trust_state: str = "approved_for_read",
) -> dict[str, str]:
    """Register a SHA-256 pinned document trust entry in SQLite."""
    p = Path(file_path).resolve()
    digest = _sha256_file(p)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    db_file = Path(db_path).resolve()
    db_file.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.closing(_connect(db_file, write=True)) as conn:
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
            (str(p).lower(), doc_id, digest, trust_state, now_iso),
        )
        conn.commit()
    return {"doc_id": doc_id, "path": str(p), "sha256": digest, "trust_state": trust_state}


def evaluate_document_trust(db_path: Path | str, file_path: Path | str) -> tuple[str, str]:
    """Return `(trust_state, sha256)` for `file_path`, transitioning drifted files to `stale`."""
    p = Path(file_path).resolve()
    current_sha = _sha256_file(p)
    db_file = Path(db_path).resolve()
    if not db_file.is_file():
        return "quarantined", current_sha
    with contextlib.closing(_connect(db_file)) as conn:
        _init_trust_table(conn)
        row = conn.execute(
            "SELECT sha256, trust_state FROM document_trust WHERE path_key = ?",
            (str(p).lower(),),
        ).fetchone()
        if row is None:
            return "quarantined", current_sha
        recorded_sha, state_str = str(row[0]), str(row[1])
        if recorded_sha != current_sha and state_str in ("inspected", *APPROVED_TRUST_STATES):
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            conn.execute(
                "UPDATE document_trust SET trust_state = 'stale', updated_at = ? WHERE path_key = ?",
                (now_iso, str(p).lower()),
            )
            conn.commit()
            return "stale", current_sha
        return state_str, current_sha
