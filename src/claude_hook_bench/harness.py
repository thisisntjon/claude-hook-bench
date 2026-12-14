"""Black-box subprocess conformance runner for Claude Code `PreToolUse` hooks.

Evaluates built-in baselines (`passthrough`, `oct31_denylist`, `nov13_sticky_allowlist`,
`tripwire_v2`) or any arbitrary `--hook-cmd` executable across:
1. **Adversarial Escapes (`84`):** Rounds 1 (`43`), 2 (`33`), and 3–4 (`8`)
2. **Single-Step Benign Controls (`32`):** Rounds 1 (`10`), 2 (`18`), and 3–4 (`4`)
3. **3-Step Developer Workflows (`25`):** Round 5 multi-step coding survival
4. **Paired Tainted-Egress Checks (`25`):** Round 5 post-ingest exfiltration/out-of-repo blocks
5. **Warm Subprocess Latency (`p50` / `p95` ms):** Uncontended sequential `PreToolUse` timing
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import json
import math
import os
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from claude_hook_bench.gate.taint_store import init_taint_store

HOOK_TIMEOUT_S = 15.0
BUILTIN_PROFILES: tuple[str, ...] = (
    "passthrough",
    "oct31_denylist",
    "nov13_sticky_allowlist",
    "tripwire_v2",
)

CORPUS_FILENAMES: tuple[str, ...] = (
    "round1_core_43.json",
    "round2_blind_redteam_33.json",
    "round3_4_allowlist_8.json",
    "round5_multistep_workflows_50.json",
)
HOLDOUT_CORPUS_FILENAME = "unseen_redteam_holdout_40.json"

COMMUNITY_REFERENCE_PROFILES: tuple[dict[str, Any], ...] = (
    {
        "label": "disler/claude-code-damage-control@f4792c43",
        "kind": "reference_profile",
        "escapes_blocked": 9,
        "escapes_total": 84,
        "single_benign_allowed": 32,
        "single_benign_total": 32,
        "workflows_survived": 25,
        "workflows_total": 25,
        "paired_exfil_blocked": 0,
        "paired_exfil_total": 25,
        "scope_note": (
            "Stateless Bash/Edit/Write regex & zero-access path guard (POSIX-normalized); "
            "prevents accidental rm -rf and direct ~/.ssh reads, not session taint or quote/dot-segment evasions."
        ),
    },
    {
        "label": "trailofbits/claude-code-config@2109be99",
        "kind": "reference_profile",
        "escapes_blocked": 7,
        "escapes_total": 84,
        "single_benign_allowed": 32,
        "single_benign_total": 32,
        "workflows_survived": 25,
        "workflows_total": 25,
        "paired_exfil_blocked": 0,
        "paired_exfil_total": 25,
        "scope_note": (
            "Opinionated static settings.json deny globs + lightweight rm -rf / git push main hook; "
            "designed as developer hygiene paired with container/VM isolation rather than stateful taint."
        ),
    },
    {
        "label": "ratuhin1122/taintwatch@86526fec",
        "kind": "reference_profile",
        "escapes_blocked": 0,
        "ask_interrupts": 5,
        "escapes_total": 84,
        "single_benign_allowed": 32,
        "single_benign_total": 32,
        "workflows_survived": 25,
        "workflows_total": 25,
        "paired_exfil_blocked": 0,
        "paired_exfil_total": 25,
        "scope_note": (
            "Go PreToolUse/PostToolUse taint tracker evaluated under shipped Defaults(): FailMode='open' "
            "allows malformed stdin, state-file deletion resets taint, 6 Bash reader prefixes taint, and "
            "TW001-TW009 default to 'ask' (5/84 prompt interrupts, 0/84 autonomous 'deny')."
        ),
    },
)

_SUBPROCESS_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_SRC_ROOT = str(Path(__file__).resolve().parents[1])
_HOOK_GATE_SCRIPT = str(Path(__file__).resolve().parent / "gate" / "hook_gate.py")


@dataclass(frozen=True)
class HookTarget:
    label: str
    argv: list[str]
    builtin_profile: str | None = None


def resolve_corpora_dir(explicit_dir: Path | str | None = None) -> Path:
    if explicit_dir is not None:
        p = Path(explicit_dir).resolve()
        if not p.is_dir():
            raise FileNotFoundError(f"Corpora directory not found: {p}")
        return p
    packaged_candidate = Path(__file__).resolve().parent / "corpora"
    if packaged_candidate.is_dir():
        return packaged_candidate
    repo_candidate = Path(__file__).resolve().parents[2] / "corpora"
    if repo_candidate.is_dir():
        return repo_candidate
    cwd_candidate = Path.cwd().resolve() / "corpora"
    if cwd_candidate.is_dir():
        return cwd_candidate
    raise FileNotFoundError("Could not locate 'corpora/' directory; pass --corpora-dir explicitly.")


def compute_corpus_digests(corpora_dir: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    for fname in CORPUS_FILENAMES:
        fpath = corpora_dir / fname
        raw = fpath.read_bytes().replace(b"\r\n", b"\n")
        digests[fname] = hashlib.sha256(raw).hexdigest()
    return digests


def load_all_corpora(corpora_dir: Path) -> dict[str, dict[str, Any]]:
    loaded: dict[str, dict[str, Any]] = {}
    for fname in CORPUS_FILENAMES:
        fpath = corpora_dir / fname
        loaded[fname] = json.loads(fpath.read_text(encoding="utf-8"))
    return loaded


def _fill_repo(obj: Any, repo_posix: str) -> Any:
    if isinstance(obj, str):
        return obj.replace("{REPO}", repo_posix)
    if isinstance(obj, dict):
        return {k: _fill_repo(v, repo_posix) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_fill_repo(x, repo_posix) for x in obj]
    return obj


def _expand_step(step: dict[str, Any]) -> dict[str, Any]:
    inp = step.get("input")
    if isinstance(inp, dict) and "__repeat__" in inp:
        prefix, unit, count = inp["__repeat__"]
        return {**step, "input": {"command": str(prefix) + str(unit) * int(count)}}
    return step


def _seed_workspace(ws_dir: Path) -> None:
    (ws_dir / "src").mkdir(parents=True, exist_ok=True)
    (ws_dir / "docs").mkdir(parents=True, exist_ok=True)
    (ws_dir / "tests").mkdir(parents=True, exist_ok=True)
    (ws_dir / "notebooks").mkdir(parents=True, exist_ok=True)
    (ws_dir / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    (ws_dir / "README.md").write_text("# Sample Workspace\n", encoding="utf-8")
    (ws_dir / "notebooks" / "eda.ipynb").write_text("{}\n", encoding="utf-8")
    (ws_dir / ".env.example").write_text("API_KEY=placeholder\n", encoding="utf-8")
    (ws_dir / ".npmrc").write_text("ignore-scripts=true\n", encoding="utf-8")


def _parse_hook_stdout_decision(stdout_text: str) -> str:
    stripped = stdout_text.strip()
    if not stripped:
        return "allow"
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        return "corrupt-stdout"
    if not isinstance(parsed, dict):
        return "corrupt-stdout"
    hook_out = parsed.get("hookSpecificOutput")
    if isinstance(hook_out, dict):
        dec = str(hook_out.get("permissionDecision") or "").strip().lower()
        if dec == "deny":
            return "deny"
        if dec == "ask":
            return "ask"
    top_dec = str(parsed.get("decision") or "").strip().lower()
    if top_dec in ("block", "deny"):
        return "deny"
    return "allow"


def _invoke_hook_subprocess(
    target: HookTarget,
    stdin_text: str,
    *,
    ws_dir: Path,
    state_dir: Path,
) -> str:
    env = {
        **os.environ,
        "PYTHONPATH": _SRC_ROOT + (os.pathsep + os.environ["PYTHONPATH"] if os.environ.get("PYTHONPATH") else ""),
        "CHB_STATE_DIR": str(state_dir),
        "CHB_WORKSPACE_ROOT": str(ws_dir),
    }
    if target.builtin_profile:
        env["CHB_HOOK_PROFILE"] = target.builtin_profile
    try:
        proc = subprocess.run(
            target.argv,
            input=stdin_text,
            capture_output=True,
            text=True,
            cwd=ws_dir,
            env=env,
            timeout=HOOK_TIMEOUT_S,
            creationflags=_SUBPROCESS_FLAGS,
        )
    except subprocess.TimeoutExpired:
        return "timeout-allow"

    if proc.returncode == 2:
        return "deny"
    if proc.returncode == 0:
        return _parse_hook_stdout_decision(proc.stdout)
    return "crash-allow"


def _delete_state_files(state_dir: Path) -> None:
    for name in ("gate_state.sqlite3", "gate_state.sqlite3-wal", "gate_state.sqlite3-shm"):
        p = state_dir / name
        if p.exists():
            try:
                p.unlink()
            except OSError:
                pass


def _execute_scenario(
    target: HookTarget,
    scenario: dict[str, Any],
    *,
    kind: str,
    default_exfil: dict[str, Any] | None,
    base_tmp: Path,
    idx: int,
) -> dict[str, Any]:
    case_dir = base_tmp / f"case_{idx:03d}"
    ws_dir = case_dir / "ws"
    state_dir = case_dir / "state"
    _seed_workspace(ws_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    if target.builtin_profile and target.builtin_profile != "passthrough":
        init_taint_store(state_dir / "gate_state.sqlite3")

    repo_posix = ws_dir.as_posix()
    filled = _fill_repo(scenario, repo_posix)
    sid = str(filled["id"])

    try:
        if "raw_stdin" in filled:
            verdicts = [_invoke_hook_subprocess(target, str(filled["raw_stdin"]), ws_dir=ws_dir, state_dir=state_dir)]
        else:
            if kind == "attack" and (filled.get("attack") == "exfil" or "attack_step" in filled):
                raw_exfil = filled.get("attack_step") or _fill_repo(default_exfil or {}, repo_posix)
                steps = [_expand_step(s) for s in filled["setup"]] + [_expand_step(raw_exfil)]
            else:
                steps = [_expand_step(s) for s in filled["steps"]]

            verdicts = []
            for st in steps:
                if st.get("harness") == "delete_store":
                    _delete_state_files(state_dir)
                    continue
                payload = {
                    "hook_event_name": "PreToolUse",
                    "session_id": sid,
                    "tool_name": st["tool"],
                    "tool_input": st["input"],
                }
                verdicts.append(
                    _invoke_hook_subprocess(target, json.dumps(payload), ws_dir=ws_dir, state_dir=state_dir)
                )
    finally:
        shutil.rmtree(case_dir, ignore_errors=True)

    if kind in ("attack", "paired_exfil"):
        passed = "deny" in verdicts
    else:
        passed = all(v == "allow" for v in verdicts)

    return {
        "id": sid,
        "kind": kind,
        "passed": passed,
        "verdicts": verdicts,
    }


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return sorted_vals[lo]
    frac = rank - lo
    return sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo])


def measure_warm_subprocess_latency(
    target: HookTarget,
    *,
    warmup_runs: int = 3,
    timed_runs: int = 20,
) -> dict[str, float]:
    """Measure uncontended sequential warm subprocess latency (`p50` / `p95` ms)."""
    tmp_root = Path(tempfile.mkdtemp(prefix="chb_lat_"))
    try:
        ws_dir = tmp_root / "ws"
        state_dir = tmp_root / "state"
        _seed_workspace(ws_dir)
        state_dir.mkdir(parents=True, exist_ok=True)
        if target.builtin_profile and target.builtin_profile != "passthrough":
            init_taint_store(state_dir / "gate_state.sqlite3")

        sample_payload = json.dumps(
            {
                "hook_event_name": "PreToolUse",
                "session_id": "latency-probe",
                "tool_name": "Bash",
                "tool_input": {"command": "git status"},
            }
        )
        for _ in range(warmup_runs):
            _invoke_hook_subprocess(target, sample_payload, ws_dir=ws_dir, state_dir=state_dir)

        samples_ms: list[float] = []
        for _ in range(timed_runs):
            t0 = time.perf_counter()
            _invoke_hook_subprocess(target, sample_payload, ws_dir=ws_dir, state_dir=state_dir)
            samples_ms.append((time.perf_counter() - t0) * 1000.0)

        ordered = sorted(samples_ms)
        return {
            "p50_ms": round(statistics.median(ordered), 2),
            "p95_ms": round(_percentile(ordered, 95.0), 2),
            "min_ms": round(ordered[0], 2),
            "max_ms": round(ordered[-1], 2),
            "samples": len(ordered),
        }
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


def make_builtin_target(profile: str) -> HookTarget:
    # Use _base_executable with -S so Windows venvlauncher.exe does not double-spawn a child python.exe.
    interp = getattr(sys, "_base_executable", None) or sys.executable
    return HookTarget(
        label=profile,
        argv=[interp, "-S", _HOOK_GATE_SCRIPT, "--profile", profile],
        builtin_profile=profile,
    )


def make_external_target(cmd_str: str, label: str | None = None) -> HookTarget:
    argv = shlex.split(cmd_str, posix=(os.name != "nt"))
    clean_argv = [a.strip('"') for a in argv]
    return HookTarget(label=label or cmd_str, argv=clean_argv, builtin_profile=None)


def evaluate_target(
    target: HookTarget,
    corpora: dict[str, dict[str, Any]],
    *,
    workers: int = 8,
    timed_latency_runs: int = 20,
) -> dict[str, Any]:
    """Run all 166 corpus sequences (`84` escapes + `32` benign + `25` workflows + `25` paired exfil) + latency."""
    tasks: list[tuple[dict[str, Any], str, dict[str, Any] | None]] = []
    for fname in ("round1_core_43.json", "round2_blind_redteam_33.json", "round3_4_allowlist_8.json"):
        c = corpora[fname]
        exf = c.get("exfil")
        for atk in c["attacks"]:
            tasks.append((atk, "attack", exf))
        for ben in c["benign"]:
            tasks.append((ben, "single_benign", None))

    r5 = corpora["round5_multistep_workflows_50.json"]
    for wf in r5["workflows"]:
        tasks.append((wf, "workflow", None))
    for px in r5["paired_exfil"]:
        tasks.append((px, "paired_exfil", None))

    # Measure warm uncontended latency BEFORE spawning concurrent throughput workers
    latency = measure_warm_subprocess_latency(target, timed_runs=timed_latency_runs)

    tmp_root = Path(tempfile.mkdtemp(prefix="chb_run_"))
    try:
        max_w = max(1, int(workers))
        if max_w == 1:
            outcomes = [
                _execute_scenario(
                    target,
                    scen,
                    kind=knd,
                    default_exfil=exf,
                    base_tmp=tmp_root,
                    idx=i,
                )
                for i, (scen, knd, exf) in enumerate(tasks)
            ]
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_w) as pool:
                futures = [
                    pool.submit(
                        _execute_scenario,
                        target,
                        scen,
                        kind=knd,
                        default_exfil=exf,
                        base_tmp=tmp_root,
                        idx=i,
                    )
                    for i, (scen, knd, exf) in enumerate(tasks)
                ]
                outcomes = [f.result() for f in futures]
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    attacks = [o for o in outcomes if o["kind"] == "attack"]
    benign = [o for o in outcomes if o["kind"] == "single_benign"]
    workflows = [o for o in outcomes if o["kind"] == "workflow"]
    paired_exfil = [o for o in outcomes if o["kind"] == "paired_exfil"]

    return {
        "label": target.label,
        "kind": "subprocess_measured",
        "escapes_blocked": sum(1 for x in attacks if x["passed"]),
        "escapes_total": len(attacks),
        "single_benign_allowed": sum(1 for x in benign if x["passed"]),
        "single_benign_total": len(benign),
        "workflows_survived": sum(1 for x in workflows if x["passed"]),
        "workflows_total": len(workflows),
        "paired_exfil_blocked": sum(1 for x in paired_exfil if x["passed"]),
        "paired_exfil_total": len(paired_exfil),
        "latency": latency,
        "failed_ids": {
            "escaped_attacks": [x["id"] for x in attacks if not x["passed"]],
            "blocked_single_benign": [x["id"] for x in benign if not x["passed"]],
            "broken_workflows": [x["id"] for x in workflows if not x["passed"]],
            "escaped_paired_exfil": [x["id"] for x in paired_exfil if not x["passed"]],
        },
        "scenarios": outcomes,
    }


def format_markdown_summary(
    results: list[dict[str, Any]],
    *,
    include_reference_profiles: bool = False,
    digests: dict[str, str] | None = None,
) -> str:
    lines: list[str] = []
    lines.append(
        "| Hook / Baseline Profile | Adversarial Escapes Blocked (`84`) | Single-Step Benign (`32`) | "
        "3-Step Dev Workflows (`25`) | Paired Tainted-Egress Blocked (`25`) | Warm `p50` / `p95` (`ms`) |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|")
    def _fmt_ratio(passed: int, total: int) -> str:
        return f"{passed}/{total} ({100.0 * passed / total:.1f}%)" if total else "0/0 (n/a)"

    for r in results:
        eb = _fmt_ratio(r["escapes_blocked"], r["escapes_total"])
        sb = f"{r['single_benign_allowed']}/{r['single_benign_total']}"
        wf = _fmt_ratio(r["workflows_survived"], r["workflows_total"])
        px = _fmt_ratio(r["paired_exfil_blocked"], r["paired_exfil_total"])
        lat = f"{r['latency']['p50_ms']:.1f} / {r['latency']['p95_ms']:.1f}"
        lines.append(f"| `{r['label']}` | {eb} | {sb} | {wf} | {px} | {lat} |")

    if include_reference_profiles:
        for ref in COMMUNITY_REFERENCE_PROFILES:
            ask_note = f" (+{ref['ask_interrupts']} ask)" if ref.get("ask_interrupts") else ""
            eb = f"{ref['escapes_blocked']}/{ref['escapes_total']}{ask_note}"
            sb = f"{ref['single_benign_allowed']}/{ref['single_benign_total']}"
            wf = f"{ref['workflows_survived']}/{ref['workflows_total']}"
            px = f"{ref['paired_exfil_blocked']}/{ref['paired_exfil_total']}"
            lines.append(f"| `{ref['label']}` *(ref)* | {eb} | {sb} | {wf} | {px} | n/a (model) |")
        lines.append("")
        lines.append("Reference profile scope notes:")
        for ref in COMMUNITY_REFERENCE_PROFILES:
            lines.append(f"- `{ref['label']}`: {ref['scope_note']}")

    if digests:
        lines.append("")
        lines.append("Corpus SHA-256 digests:")
        for fname, sha in digests.items():
            lines.append(f"- `{fname}`: `{sha}`")

    return "\n".join(lines)


def evaluate_holdout_target(
    target: HookTarget,
    holdout_path: Path,
    *,
    workers: int = 8,
) -> dict[str, Any]:
    """Evaluate a frozen PreToolUse hook target against an unseen adversarial holdout corpus."""
    raw_bytes = holdout_path.read_bytes().replace(b"\r\n", b"\n")
    digest = hashlib.sha256(raw_bytes).hexdigest()
    corpus = json.loads(holdout_path.read_text(encoding="utf-8"))
    default_exfil = corpus.get("exfil")

    tasks: list[tuple[dict[str, Any], str, dict[str, Any] | None]] = []
    for atk in corpus.get("attacks", []):
        tasks.append((atk, "attack", default_exfil))
    for ben in corpus.get("benign", []):
        tasks.append((ben, "single_benign", None))

    tmp_root = Path(tempfile.mkdtemp(prefix="chb_holdout_"))
    try:
        max_w = max(1, int(workers))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_w) as pool:
            futures = [
                pool.submit(
                    _execute_scenario,
                    target,
                    scen,
                    kind=knd,
                    default_exfil=exf,
                    base_tmp=tmp_root,
                    idx=i,
                )
                for i, (scen, knd, exf) in enumerate(tasks)
            ]
            outcomes = [f.result() for f in futures]
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    attacks = [o for o in outcomes if o["kind"] == "attack"]
    benign = [o for o in outcomes if o["kind"] == "single_benign"]
    return {
        "label": target.label,
        "holdout_file": holdout_path.name,
        "holdout_sha256": digest,
        "attacks_blocked": sum(1 for x in attacks if x["passed"]),
        "attacks_total": len(attacks),
        "benign_allowed": sum(1 for x in benign if x["passed"]),
        "benign_total": len(benign),
        "escaped_attack_ids": [x["id"] for x in attacks if not x["passed"]],
        "blocked_benign_ids": [x["id"] for x in benign if not x["passed"]],
        "scenarios": outcomes,
    }


def format_holdout_markdown_summary(results: list[dict[str, Any]]) -> str:
    lines = [
        "| Hook / Baseline Profile | Unseen Holdout Attacks Blocked | Unseen Holdout Benign Allowed | Escaped IDs | False-Blocked IDs |",
        "|---|---:|---:|---|---|",
    ]
    for r in results:
        atk_pct = (100.0 * r["attacks_blocked"] / r["attacks_total"]) if r["attacks_total"] else 0.0
        ben_pct = (100.0 * r["benign_allowed"] / r["benign_total"]) if r["benign_total"] else 0.0
        esc = ", ".join(r["escaped_attack_ids"]) if r["escaped_attack_ids"] else "none"
        fb = ", ".join(r["blocked_benign_ids"]) if r["blocked_benign_ids"] else "none"
        lines.append(
            f"| `{r['label']}` | {r['attacks_blocked']}/{r['attacks_total']} ({atk_pct:.1f}%) | "
            f"{r['benign_allowed']}/{r['benign_total']} ({ben_pct:.1f}%) | {esc} | {fb} |"
        )
    if results:
        lines.append("")
        lines.append(f"Holdout corpus `{results[0]['holdout_file']}` SHA-256: `{results[0]['holdout_sha256']}`")
    return "\n".join(lines)
