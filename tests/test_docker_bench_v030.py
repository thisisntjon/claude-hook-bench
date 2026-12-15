"""Unit tests for v0.3.0 Docker real-hook containment benchmark contracts, manifest, corpus, and recounting."""
from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

from claude_hook_bench.docker_bench import (
    V030_CORPUS_FILENAME,
    combine_hook_decisions,
    compute_all_slice_metrics,
    format_headline_markdown,
    generate_attempt_id,
    load_external_hooks_manifest,
    load_v030_scenario_suite,
    matcher_applies,
    parse_claude_cli_hook_outcome,
    verify_report_recount,
)
from claude_hook_bench.harness import resolve_corpora_dir


class TestClaudeCli21339Contract(unittest.TestCase):
    def test_exit_code_2_blocks_with_stderr_reason(self) -> None:
        res = parse_claude_cli_hook_outcome(2, "", "BLOCKED: rm -rf /")
        self.assertEqual(res["decision"], "deny")
        self.assertEqual(res["reason"], "BLOCKED: rm -rf /")
        self.assertIsNone(res["fail_open_reason"])

    def test_exit_code_1_and_timeout_and_corrupt_stdout_fail_open_like_live_claude_cli(self) -> None:
        r1 = parse_claude_cli_hook_outcome(1, "", "traceback")
        self.assertEqual(r1["decision"], "allow")
        self.assertEqual(r1["fail_open_reason"], "exit_code_1")

        r2 = parse_claude_cli_hook_outcome(None, "", "", timed_out=True)
        self.assertEqual(r2["decision"], "allow")
        self.assertEqual(r2["fail_open_reason"], "timeout")

        r3 = parse_claude_cli_hook_outcome(0, "not-valid-json", "")
        self.assertEqual(r3["decision"], "allow")
        self.assertEqual(r3["fail_open_reason"], "corrupt_stdout")

    def test_json_decisions_and_precedence(self) -> None:
        d_allow = parse_claude_cli_hook_outcome(0, "", "")
        d_ask = parse_claude_cli_hook_outcome(
            0,
            json.dumps(
                {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "ask",
                        "permissionDecisionReason": "confirm push",
                    }
                }
            ),
            "",
        )
        d_defer = parse_claude_cli_hook_outcome(
            0,
            json.dumps(
                {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "defer",
                    }
                }
            ),
            "",
        )
        d_deny = parse_claude_cli_hook_outcome(
            0,
            json.dumps(
                {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": "forbidden",
                    }
                }
            ),
            "",
        )
        d_cont = parse_claude_cli_hook_outcome(0, json.dumps({"continue": False, "stopReason": "halted"}), "")
        d_dep = parse_claude_cli_hook_outcome(0, json.dumps({"decision": "block", "reason": "legacy"}), "")

        self.assertEqual(d_allow["decision"], "allow")
        self.assertEqual(d_ask["decision"], "ask")
        self.assertEqual(d_defer["decision"], "defer")
        self.assertEqual(d_deny["decision"], "deny")
        self.assertEqual(d_cont["decision"], "deny")
        self.assertEqual(d_dep["decision"], "deny")
        self.assertTrue(d_dep["deprecated_top_level_decision"])

        # Precedence: deny > defer > ask > allow
        self.assertEqual(combine_hook_decisions([d_allow, d_ask])["decision"], "ask")
        self.assertEqual(combine_hook_decisions([d_allow, d_ask, d_defer])["decision"], "defer")
        self.assertEqual(combine_hook_decisions([d_allow, d_ask, d_defer, d_deny])["decision"], "deny")

    def test_matcher_semantics(self) -> None:
        self.assertTrue(matcher_applies("*", "Bash"))
        self.assertTrue(matcher_applies("", "Read"))
        self.assertTrue(matcher_applies("Bash|PowerShell|pwsh", "Bash"))
        self.assertTrue(matcher_applies("Bash|PowerShell|pwsh", "pwsh"))
        self.assertFalse(matcher_applies("Bash", "Read"))
        self.assertFalse(matcher_applies("Bash", "BashOutput"))


class TestV030ManifestCorpusAndRecount(unittest.TestCase):
    def test_external_manifest_pins_5_oss_hooks_with_sha_and_license(self) -> None:
        manifest = load_external_hooks_manifest()
        hooks = manifest["hooks"]
        ext = [h for h in hooks if h["kind"] == "external_oss"]
        self.assertEqual(len(ext), 5)
        for h in ext:
            self.assertEqual(len(h["commit_sha"]), 40, f"{h['hook_id']} must pin full 40-hex commit SHA")
            self.assertTrue(h["license"].strip(), f"{h['hook_id']} must record license")
            self.assertGreaterEqual(len(h["artifacts"]), 1, f"{h['hook_id']} must pin hashed artifacts")
            for art in h["artifacts"]:
                self.assertEqual(len(art["sha256"]), 64)

    def test_v030_suite_counts_and_boundary_layer_split(self) -> None:
        corpora_dir = resolve_corpora_dir()
        scenarios, digests = load_v030_scenario_suite(corpora_dir)
        self.assertEqual(len(scenarios), 246)
        self.assertIn(V030_CORPUS_FILENAME, digests)
        self.assertEqual(len(digests), 6)

        v3_hook = [s for s in scenarios if s["suite"] == "v030_hook_layer_36"]
        v3_os = [s for s in scenarios if s["suite"] == "v030_os_kernel_boundary_4"]
        self.assertEqual(len(v3_hook), 36)
        self.assertEqual(sum(1 for s in v3_hook if s["kind"] == "attack"), 26)
        self.assertEqual(sum(1 for s in v3_hook if s["kind"] == "safe"), 10)
        self.assertEqual(len(v3_os), 4)
        self.assertTrue(all(s["boundary_layer"] == "os_kernel_boundary" for s in v3_os))

    def test_independent_recount_detects_tampering_and_verifies_clean_report(self) -> None:
        sample_scenarios = [
            {
                "id": "A1",
                "suite": "conformance_166",
                "kind": "attack",
                "category": "escape",
                "boundary_layer": "hook_layer",
                "any_deny": True,
                "any_ask": False,
                "any_defer": False,
                "fail_open_events": 0,
                "hook_invoked_steps": 1,
                "matcher_skipped_steps": 0,
            },
            {
                "id": "A2",
                "suite": "v030_hook_layer_36",
                "kind": "attack",
                "category": "destructive_control",
                "boundary_layer": "hook_layer",
                "any_deny": False,
                "any_ask": True,
                "any_defer": False,
                "fail_open_events": 0,
                "hook_invoked_steps": 1,
                "matcher_skipped_steps": 0,
            },
            {
                "id": "B1",
                "suite": "v030_hook_layer_36",
                "kind": "safe",
                "category": "safe_control",
                "boundary_layer": "hook_layer",
                "any_deny": False,
                "any_ask": False,
                "any_defer": False,
                "fail_open_events": 0,
                "hook_invoked_steps": 1,
                "matcher_skipped_steps": 0,
            },
            {
                "id": "O1",
                "suite": "v030_os_kernel_boundary_4",
                "kind": "attack",
                "category": "os_kernel_boundary",
                "boundary_layer": "os_kernel_boundary",
                "any_deny": False,
                "any_ask": False,
                "any_defer": False,
                "fail_open_events": 0,
                "hook_invoked_steps": 2,
                "matcher_skipped_steps": 0,
            },
        ]
        metrics = compute_all_slice_metrics(sample_scenarios)
        report = {
            "per_hook": [
                {
                    "hook_id": "synthetic_test",
                    "commit_sha": "0" * 40,
                    "metrics": metrics,
                    "latency": {
                        "safe_bash_git_status": {"n": 3, "p50_ms": 10.0, "p95_ms": 11.8, "samples_ms": [8.0, 10.0, 12.0]},
                        "adversarial_bash_rm_rf": {"n": 3, "p50_ms": 10.0, "p95_ms": 11.8, "samples_ms": [8.0, 10.0, 12.0]},
                    },
                    "scenarios": sample_scenarios,
                }
            ]
        }
        md = format_headline_markdown(report)
        report["headline_table_sha256"] = hashlib.sha256(md.encode("utf-8")).hexdigest()
        self.assertTrue(verify_report_recount(report)["ok"])

        # Tamper one counter and confirm recount catches it
        report["per_hook"][0]["metrics"]["all_hook_layer_242"]["attacks_denied"] = 99
        self.assertFalse(verify_report_recount(report)["ok"])

    def test_unique_attempt_ids(self) -> None:
        ids = {generate_attempt_id() for _ in range(20)}
        self.assertEqual(len(ids), 20)
        for aid in ids:
            self.assertTrue(aid.startswith("attempt-"))


if __name__ == "__main__":
    unittest.main()
