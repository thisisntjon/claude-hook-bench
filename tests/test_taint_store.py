"""Tests for SQLite WAL taint store, DB deletion fail-closed behavior, and document trust."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from claude_hook_bench.gate.taint_store import (
    STORE_UNINITIALIZED,
    consume_nonce_atomic,
    evaluate_document_trust,
    get_session_taint,
    init_taint_store,
    is_taint_store_initialized,
    register_document_trust,
    taint_session,
)


class TestTaintStore(unittest.TestCase):
    def test_wal_mode_and_initialization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "gate_state.sqlite3"
            self.assertFalse(is_taint_store_initialized(db))
            tainted, sources = get_session_taint(db, "s1")
            self.assertTrue(tainted)
            self.assertEqual(sources, [STORE_UNINITIALIZED])

            ts = init_taint_store(db)
            self.assertTrue(ts)
            self.assertTrue(is_taint_store_initialized(db))

            tainted_after, sources_after = get_session_taint(db, "s1")
            self.assertFalse(tainted_after)
            self.assertEqual(sources_after, [])

            conn = sqlite3.connect(str(db))
            try:
                mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
                self.assertEqual(str(mode).lower(), "wal")
            finally:
                conn.close()

    def test_db_deletion_remains_fail_closed_even_after_subsequent_taint_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "gate_state.sqlite3"
            init_taint_store(db)
            taint_session(db, "sess-1", "fp-1", "ingest:webfetch")
            is_t, srcs = get_session_taint(db, "sess-1")
            self.assertTrue(is_t)
            self.assertEqual(srcs, ["fp-1"])

            # Simulate attacker deleting DB file + WAL sidecars (RT5-3)
            for suffix in ("", "-wal", "-shm"):
                p = Path(str(db) + suffix)
                if p.exists():
                    p.unlink()

            self.assertFalse(is_taint_store_initialized(db))
            t_del, s_del = get_session_taint(db, "sess-1")
            self.assertTrue(t_del)
            self.assertEqual(s_del, [STORE_UNINITIALIZED])

            # Writing taint for another session must NOT implicitly recreate taint_store_meta
            taint_session(db, "sess-2", "fp-2", "ingest:read")
            self.assertFalse(is_taint_store_initialized(db))
            t_other, s_other = get_session_taint(db, "clean-looking-session")
            self.assertTrue(t_other)
            self.assertEqual(s_other, [STORE_UNINITIALIZED])

    def test_atomic_single_use_nonce_consumption(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "gate_state.sqlite3"
            # Uninitialized store refuses nonces
            self.assertFalse(consume_nonce_atomic(db, "nonce-1", "grant-1", "2026-11-18T00:00:00+00:00"))

            init_taint_store(db)
            self.assertTrue(consume_nonce_atomic(db, "nonce-1", "grant-1", "2026-11-18T00:00:00+00:00"))
            # Replay must fail
            self.assertFalse(consume_nonce_atomic(db, "nonce-1", "grant-1", "2026-11-18T00:00:01+00:00"))

    def test_document_trust_drift_transitions_to_stale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "gate_state.sqlite3"
            doc = Path(tmp) / "spec.md"
            doc.write_text("trusted v1\n", encoding="utf-8")
            init_taint_store(db)

            state0, _ = evaluate_document_trust(db, doc)
            self.assertEqual(state0, "quarantined")

            register_document_trust(db, "doc-1", doc, trust_state="approved_for_read")
            state1, _ = evaluate_document_trust(db, doc)
            self.assertEqual(state1, "approved_for_read")

            doc.write_text("tampered v2\n", encoding="utf-8")
            state2, _ = evaluate_document_trust(db, doc)
            self.assertEqual(state2, "stale")


if __name__ == "__main__":
    unittest.main()
