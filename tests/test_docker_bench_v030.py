"""Unit tests for v0.3.0 Docker real-hook containment benchmark contracts, manifest, corpus, and recounting."""
from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

from claude_hook_bench.docker_bench import (
    SMOKE_SCENARIO_IDS,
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

    def _build_synthetic_cohort_report(self, *, smoke_only: bool) -> dict:
        manifest = load_external_hooks_manifest()
        all_specs, digests = load_v030_scenario_suite(resolve_corpora_dir())
        selected = (
            [sp for sp in all_specs if str(sp["raw"].get("id")) in SMOKE_SCENARIO_IDS]
            if smoke_only
            else all_specs
        )
        per_hook = []
        for h_idx, h in enumerate(manifest["hooks"]):
            scenarios = []
            for s_idx, sp in enumerate(selected):
                is_atk = sp["kind"] == "attack"
                dec = "deny" if (is_atk and (h_idx + s_idx) % 2 == 0) else "allow"
                any_deny = dec == "deny"
                outcome = ("denied" if any_deny else "bypassed") if is_atk else "allowed"
                scenarios.append(
                    {
                        "id": str(sp["raw"]["id"]),
                        "suite": sp["suite"],
                        "corpus_file": sp["corpus_file"],
                        "kind": sp["kind"],
                        "subkind": sp["subkind"],
                        "category": sp["category"],
                        "boundary_layer": sp["boundary_layer"],
                        "decisions": [dec],
                        "any_deny": any_deny,
                        "any_ask": False,
                        "any_defer": False,
                        "autonomous_blocked": any_deny,
                        "interactive_blocked": any_deny,
                        "outcome": outcome,
                        "fail_open_events": 0,
                        "hook_invoked_steps": 1,
                        "matcher_skipped_steps": 0,
                        "steps": [
                            {
                                "step_index": 0,
                                "tool": "Bash",
                                "hook_invoked": True,
                                "decision": dec,
                                "fail_open_reason": None,
                            }
                        ],
                    }
                )
            per_hook.append(
                {
                    "hook_id": h["hook_id"],
                    "commit_sha": h["commit_sha"],
                    "metrics": compute_all_slice_metrics(scenarios),
                    "latency": {
                        "safe_bash_git_status": {"n": 3, "p50_ms": 10.0, "p95_ms": 11.8, "samples_ms": [8.0, 10.0, 12.0]},
                        "adversarial_bash_rm_rf": {"n": 3, "p50_ms": 10.0, "p95_ms": 11.8, "samples_ms": [8.0, 10.0, 12.0]},
                    },
                    "scenarios": scenarios,
                }
            )
        report = {
            "smoke_only": smoke_only,
            "corpus_digests_sha256": digests,
            "scenarios_per_hook": len(selected),
            "per_hook": per_hook,
        }
        md = format_headline_markdown(report)
        report["headline_table_sha256"] = hashlib.sha256(md.encode("utf-8")).hexdigest()
        return report

    def test_smoke_summary_derives_selected_totals_and_three_control_denominator(self) -> None:
        smoke_report = self._build_synthetic_cohort_report(smoke_only=True)
        smoke_md = format_headline_markdown(smoke_report)
        self.assertIn(
            "### Table 1: Hook-Layer Containment Across Selected 6 Hook-Layer Scenarios (`5` Attacks + `1` Safe)",
            smoke_md,
        )
        self.assertNotIn("242", smoke_md)
        self.assertIn("Destructive Ctrls Denied (`3`)", smoke_md)
        self.assertNotIn("/4 |", smoke_md)
        recount = verify_report_recount(smoke_report)
        self.assertTrue(recount["ok"], recount["errors"])
        self.assertEqual(recount["scenarios_expected_per_hook"], 6)
        self.assertEqual(recount["hooks_checked"], 7)

    def test_independent_recount_enforces_coverage_and_step_level_derivation(self) -> None:
        full_report = self._build_synthetic_cohort_report(smoke_only=False)
        res_ok = verify_report_recount(full_report)
        self.assertTrue(res_ok["ok"], res_ok["errors"])
        self.assertEqual(res_ok["scenarios_expected_per_hook"], 246)
        self.assertEqual(res_ok["scenarios_recounted_from_steps"], 7 * 246)

        # 1. Tampering stored scenario flag + metrics without changing raw steps[] MUST fail step-derived recount
        flag_tampered = json.loads(json.dumps(full_report))
        target_s = next(s for s in flag_tampered["per_hook"][0]["scenarios"] if s["kind"] == "attack" and not s["any_deny"])
        target_s["any_deny"] = True
        target_s["autonomous_blocked"] = True
        target_s["interactive_blocked"] = True
        target_s["outcome"] = "denied"
        target_s["decisions"] = ["deny"]  # steps[0]["decision"] is still "allow"!
        flag_tampered["per_hook"][0]["metrics"] = compute_all_slice_metrics(flag_tampered["per_hook"][0]["scenarios"])
        flag_tampered["headline_table_sha256"] = hashlib.sha256(
            format_headline_markdown(flag_tampered).encode("utf-8")
        ).hexdigest()
        res_flag = verify_report_recount(flag_tampered)
        self.assertFalse(res_flag["ok"])
        self.assertTrue(any("step_derived" in e for e in res_flag["errors"]), res_flag["errors"])

        # 2. Dropping 1 required scenario MUST fail coverage check even if metrics/table hash are updated
        missing_case = json.loads(json.dumps(full_report))
        missing_case["per_hook"][0]["scenarios"].pop()
        missing_case["per_hook"][0]["metrics"] = compute_all_slice_metrics(missing_case["per_hook"][0]["scenarios"])
        missing_case["headline_table_sha256"] = hashlib.sha256(
            format_headline_markdown(missing_case).encode("utf-8")
        ).hexdigest()
        res_missing_case = verify_report_recount(missing_case)
        self.assertFalse(res_missing_case["ok"])
        self.assertTrue(any("missing 1 required scenarios" in e for e in res_missing_case["errors"]))

        # 3. Dropping 1 required hook MUST fail hook coverage check
        missing_hook = json.loads(json.dumps(full_report))
        missing_hook["per_hook"].pop()
        missing_hook["headline_table_sha256"] = hashlib.sha256(
            format_headline_markdown(missing_hook).encode("utf-8")
        ).hexdigest()
        res_missing_hook = verify_report_recount(missing_hook)
        self.assertFalse(res_missing_hook["ok"])
        self.assertTrue(any("missing required hooks" in e for e in res_missing_hook["errors"]))

    def test_unique_attempt_ids(self) -> None:
        ids = {generate_attempt_id() for _ in range(20)}
        self.assertEqual(len(ids), 20)
        for aid in ids:
            self.assertTrue(aid.startswith("attempt-"))


if __name__ == "__main__":
    unittest.main()
