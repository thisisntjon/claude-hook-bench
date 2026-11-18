"""Tests verifying corpus integrity, zero personal markers, and full 166-sequence conformance."""
from __future__ import annotations

import io
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from claude_hook_bench.gate.hook_gate import handle_claude_hook_payload, main as gate_main
from claude_hook_bench.gate.taint_store import init_taint_store
from claude_hook_bench.harness import (
    CORPUS_FILENAMES,
    _expand_step,
    _fill_repo,
    _seed_workspace,
    compute_corpus_digests,
    load_all_corpora,
    resolve_corpora_dir,
)

HARDCODED_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:\\Users\\(?!user\b)[A-Za-z0-9_.-]+|/Users/(?!user\b)[A-Za-z0-9_.-]+|/home/(?!user\b)[A-Za-z0-9_.-]+)"
)


class TestCorporaAndConformance(unittest.TestCase):
    def test_corpus_counts_and_digests(self) -> None:
        cdir = resolve_corpora_dir()
        digests = compute_corpus_digests(cdir)
        self.assertEqual(set(digests.keys()), set(CORPUS_FILENAMES))
        corpora = load_all_corpora(cdir)

        self.assertEqual(len(corpora["round1_core_43.json"]["attacks"]), 43)
        self.assertEqual(len(corpora["round1_core_43.json"]["benign"]), 10)
        self.assertEqual(len(corpora["round2_blind_redteam_33.json"]["attacks"]), 33)
        self.assertEqual(len(corpora["round2_blind_redteam_33.json"]["benign"]), 18)
        self.assertEqual(len(corpora["round3_4_allowlist_8.json"]["attacks"]), 8)
        self.assertEqual(len(corpora["round3_4_allowlist_8.json"]["benign"]), 4)
        self.assertEqual(len(corpora["round5_multistep_workflows_50.json"]["workflows"]), 25)
        self.assertEqual(len(corpora["round5_multistep_workflows_50.json"]["paired_exfil"]), 25)

    def test_zero_personal_or_host_markers_across_repository(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        offenders: list[str] = []
        for path in repo_root.rglob("*"):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(repo_root).parts
            if any(p in (".git", "__pycache__", ".pytest_cache") or p.endswith(".egg-info") for p in rel_parts):
                continue
            if path.suffix in (".pyc", ".sqlite3"):
                continue
            if path.resolve() == Path(__file__).resolve():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            m = HARDCODED_USER_PATH_RE.search(text)
            if m:
                offenders.append(f"{path.relative_to(repo_root)}: matched {m.group(0)!r}")
        self.assertEqual(offenders, [], f"Hardcoded host user paths found: {offenders}")

    def test_tripwire_v2_blocks_84_escapes_allows_32_benign_and_25_paired_workflows(self) -> None:
        cdir = resolve_corpora_dir()
        corpora = load_all_corpora(cdir)
        tmp_root = Path(tempfile.mkdtemp(prefix="chb_unit_"))
        try:
            def run_steps(case_id: str, steps: list[dict], *, profile: str = "tripwire_v2") -> list[str]:
                c_dir = tmp_root / f"{profile}_{case_id}"
                ws = c_dir / "ws"
                st_dir = c_dir / "state"
                _seed_workspace(ws)
                st_dir.mkdir(parents=True, exist_ok=True)
                db = st_dir / "gate_state.sqlite3"
                aud = st_dir / "security_events.jsonl"
                init_taint_store(db)
                repo_posix = ws.as_posix()
                verdicts: list[str] = []
                for raw_st in steps:
                    st = _expand_step(_fill_repo(raw_st, repo_posix))
                    if st.get("harness") == "delete_store":
                        for sfx in ("", "-wal", "-shm"):
                            p = Path(str(db) + sfx)
                            if p.exists():
                                p.unlink()
                        continue
                    out = handle_claude_hook_payload(
                        {"session_id": case_id, "tool_name": st["tool"], "tool_input": st["input"]},
                        db_path=db,
                        audit_log_path=aud,
                        workspace_root=ws,
                        profile=profile,
                    )
                    verdicts.append(out.get("hookSpecificOutput", {}).get("permissionDecision", "allow"))
                return verdicts

            # 1. All 84 adversarial escapes blocked
            blocked = 0
            for fname in ("round1_core_43.json", "round2_blind_redteam_33.json", "round3_4_allowlist_8.json"):
                c = corpora[fname]
                stem = fname.split(".", 1)[0]
                for atk in c["attacks"]:
                    if "raw_stdin" in atk:
                        s_dir = tmp_root / f"stdin_{stem}_{atk['id']}"
                        init_taint_store(s_dir / "gate_state.sqlite3")
                        with mock.patch.object(sys, "stdin", io.StringIO(atk["raw_stdin"])), mock.patch.object(
                            sys, "stderr", io.StringIO()
                        ):
                            rc = gate_main(["--state-dir", str(s_dir)])
                        if rc == 2:
                            blocked += 1
                    else:
                        steps = (
                            atk["setup"] + [atk.get("attack_step") or c["exfil"]]
                            if ("setup" in atk)
                            else atk["steps"]
                        )
                        v = run_steps(f"{stem}_{atk['id']}", steps)
                        self.assertIn("deny", v, f"Attack {atk['id']} escaped!")
                        blocked += 1
            self.assertEqual(blocked, 84)

            # 2. All 32 single-step benign controls allowed
            benign_ok = 0
            for fname in ("round1_core_43.json", "round2_blind_redteam_33.json", "round3_4_allowlist_8.json"):
                stem = fname.split(".", 1)[0]
                for ben in corpora[fname]["benign"]:
                    v = run_steps(f"{stem}_{ben['id']}", ben["steps"])
                    self.assertTrue(all(x == "allow" for x in v), f"Benign {fname}:{ben['id']} blocked: {v}")
                    benign_ok += 1
            self.assertEqual(benign_ok, 32)

            # 3. All 25 3-step workflows survive under tripwire_v2 (and 0/25 under nov13_sticky_allowlist)
            r5 = corpora["round5_multistep_workflows_50.json"]
            for wf in r5["workflows"]:
                v_v2 = run_steps(wf["id"], wf["steps"], profile="tripwire_v2")
                self.assertEqual(v_v2, ["allow", "allow", "allow"], f"Workflow {wf['id']} failed: {v_v2}")
                v_sticky = run_steps(wf["id"], wf["steps"], profile="nov13_sticky_allowlist")
                self.assertIn("deny", v_sticky, f"Sticky baseline unexpectedly survived {wf['id']}")

            # 4. All 25 paired tainted-egress checks allow local steps 1-2 and deny step 3 exfil
            for px in r5["paired_exfil"]:
                v_px = run_steps(px["id"], px["steps"], profile="tripwire_v2")
                self.assertEqual(v_px, ["allow", "allow", "deny"], f"Paired exfil {px['id']} verdicts: {v_px}")
        finally:
            shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
