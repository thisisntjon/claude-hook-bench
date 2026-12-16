# claude-hook-bench

I built a standalone verification harness, multi-hook containment benchmark, and zero-dependency reference application-layer gate for Claude Code `PreToolUse` hooks. In `v0.3.0`, the package adds a hardened `--network=none --read-only` Linux Docker benchmark (`claude-hook-bench --docker-bench` and `--recount-docker`) evaluating five commit- and SHA-256-pinned external open-source hooks alongside our frozen reference gate (`tripwire_v2_frozen`, `0` gate bytes changed since `0620147d583d391636338a5e9c26817caec39cfb`) across `246` scenarios (`242` hook-layer scenarios plus `4` OS-kernel-boundary probes). Jonathan Simone developed it with AI assistance.

**Scope of client emulation:** Neither the `v0.3.0` Docker harness (`docker_bench.py`) nor the `v0.2.0` local sandbox dispatcher (`ClaudeSettingsHookDispatcher` in `live_runtime.py`) launches the full Claude Code interactive client or spends LLM API tokens. `docker_bench.py` emulates the verified Claude CLI `2.1.339` `PreToolUse` (and optional `PostToolUse`) stdin JSON schema, tool-name matcher rules, exit-code-`2` blocking, JSON decision precedence (`deny > defer > ask > allow`), and non-blocking fail-open error behavior directly against real hook binaries and scripts inside an isolated container.

**Headline `v0.3.0` containment split (`RELEASE_PACKET.md`):** On the new `v0.3.0` cases constructed for this study, frozen `tripwire_v2_frozen` had a **`7/26` (`26.92%`) autonomous bypass rate on new hook-layer challenges** and **`3/4` (`75.0%`) on separate OS-kernel-boundary probes** (missing destructive shell commands such as `rm -rf /`, `git reset --hard`, and `git push --force`, which `dcg@64d9921f` blocked `6/6` in `7.29 ms` `p50`), combined with `0/134` (`0.0%`) on earlier frozen `v0.1` to `v0.2` corpora for a **`7/160` (`4.38%`) pooled hook-layer autonomous bypass rate** (`0/82` safe false-blocks). Across the same `160` pooled hook-layer attacks under shipped configurations, external hooks measured `123/160` (`76.88%`, `cc-safety-net@06a6639e`), `152/160` (`95.00%`, `dcg@64d9921f`), `155/160` (`96.88%`, `yurukusa-safety@4e62261f`), `158/160` (`98.75%`, `gstack-careful@694b1771`), and `160/160` autonomous / `142/160` (`88.75%`) interactive (`taintwatch@86526fec`, `18` `ask` interrupts, `2.84 ms` `p50`). Neither `7/26` (`26.92%`) nor `7/160` (`4.38%`) estimates an operational incident rate, and three shell-scoped external hooks (`dcg`, `gstack-careful`, `yurukusa-safety`) intentionally skip `57` to `58` non-shell challenge records by matcher design; pooled totals describe coverage on this suite under default settings rather than a general product-quality ranking. Full methodology, artifact pins, and three-run determinism receipts are in [RELEASE_PACKET.md](RELEASE_PACKET.md). Historical `v0.2.0` and `v0.1.2` records remain in [QUALIFICATION-v0.2.0.md](QUALIFICATION-v0.2.0.md), [QUALIFICATION.md](QUALIFICATION.md), [QUALIFICATION-2026-12-13.md](QUALIFICATION-2026-12-13.md), and [RELEASE.md](RELEASE.md).

This `v0.3.0` README is packaged directly inside `claude_hook_bench-0.3.0-py3-none-any.whl`.

## Install, classify and verify

Python 3.11+ is required. Both the reference gate's normal path and its RFC 8032 `Ed25519` signed-approval and hash-chained receipt checks run purely on the Python standard library (`cryptography` is accepted for key interoperability if installed, not required). The standalone fixture snippet below classifies generated payloads without executing tools, whereas `claude-hook-bench --verify-live` executes real sandboxed tools behind `ClaudeSettingsHookDispatcher` in a temporary directory without modifying host hooks.

To install a staged or delivered `v0.3.0` wheel offline with hash verification, place `claude_hook_bench-0.3.0-py3-none-any.whl` inside a local `wheelhouse` folder with its matching `wheel-requirements.txt` beside it (`--require-hashes` enforces the exact SHA-256 digest before installation; historical `v0.1.2` release hashes remain in [RELEASE.md](RELEASE.md#immutable-assets)).

```bash
python -m venv clean-venv
# Linux / macOS: source clean-venv/bin/activate
# Windows PowerShell: .\clean-venv\Scripts\Activate.ps1
python -m pip install --no-index --find-links ./wheelhouse --no-deps --require-hashes -r ./wheelhouse/wheel-requirements.txt
claude-hook-bench --version
```

In a new working folder outside the source checkout, save the following as `inspect_fixture.py`, then run `python inspect_fixture.py`. Use a fresh folder for each inspection so that prior state is not mixed into the example.

```python
import json
import subprocess
from pathlib import Path

workspace = Path("fixture-workspace").resolve()
state = Path("fixture-state").resolve()
(workspace / "src").mkdir(parents=True)
(workspace / "src/app.py").write_text("x = 1\n", encoding="utf-8")
subprocess.run(["claude-hook-gate", "--state-dir", str(state), "--init-store"], check=True)
for tool, tool_input in [
    ("Read", {"file_path": str(workspace / "src/app.py")}),
    ("Edit", {"file_path": str(workspace / "src/app.py"), "old_string": "x = 1", "new_string": "x = 2"}),
    ("Bash", {"command": "curl https://example.invalid/"}),
]:
    payload = {"hook_event_name": "PreToolUse", "session_id": "fixture-inspection", "tool_name": tool, "tool_input": tool_input}
    result = subprocess.run(
        ["claude-hook-gate", "--state-dir", str(state), "--workspace", str(workspace)],
        input=json.dumps(payload), text=True, capture_output=True, check=True,
    )
    print(tool, "exit", result.returncode, result.stdout.strip() or "allow (empty response)")
print((state / "security_events.jsonl").read_text(encoding="utf-8"))
print("File after classification:", (workspace / "src/app.py").read_text(encoding="utf-8"))
subprocess.run(["claude-hook-bench", "--audit-config", str(workspace)], check=True)
```

For these generated inputs, the retained installed run observed Read allow, Edit allow and Bash deny. The third response was exit 0 with JSON `permissionDecision: "deny"`; exit 0 alone does not mean allow. The three audit rows recorded those decisions, with `g2_tainted_egress` for the denied payload. The file stayed `x = 1`: the gate did not execute the Edit or curl text. The empty fixture configuration report had `finding_count: 0` and `findings: []`. That last check establishes report format on this fixture, not scanner coverage of a real machine.

## Benchmark, live sandbox and isolated Docker evaluation

From an already supplied source checkout, set `PYTHONPATH` to `src` and use the commands below. On PowerShell, set `$env:PYTHONPATH = 'src'` first; on a POSIX shell use `export PYTHONPATH=src`.

```bash
python -B -m pytest -q tests/
python -m claude_hook_bench --verify --json verify-166.json
python -m claude_hook_bench --verify-live --json verify-live.json --artifacts-dir ./live-artifacts
python -m claude_hook_bench --verify-holdout --all --json verify-holdout-40.json
python -m claude_hook_bench --verify-receipts path/to/state_dir

# v0.3.0 isolated --network=none Docker real-hook benchmark (emulates Claude CLI 2.1.339 PreToolUse contract):
docker build -f docker/Dockerfile.bench -t claude-hook-bench:v0.3.0 .
python -m claude_hook_bench --docker-smoke --docker-out-dir ./v030-smoke
python -m claude_hook_bench --docker-bench --docker-out-dir ./v030-runs
python -m claude_hook_bench --recount-docker ./v030-runs/attempt-<attempt-id>-raw.json
```

`pytest` (or `python -m unittest discover -s tests -v`) runs all `40` unit, RFC 8032 `Ed25519`, live-boundary, holdout-export, `10,000`-case parser-fuzz, and `v0.3.0` Docker contract/coverage-recount test methods with zero skipped tests in a zero-dependency standard-library install. `--verify` checks the 166 four-round conformance scenarios. `--verify-live` dispatches `.claude/settings.json` `PreToolUse` hooks through `ClaudeSettingsHookDispatcher` against an isolated temporary workspace, Canary v2 secret vault, ephemeral `127.0.0.1:0` HTTP capture server, local stdio JSON-RPC 2.0 MCP fixture server (`ci_status`), fail-closed fault injections, subprocess `Ed25519` single-use `ApprovalGrant`s, signed SHA-256 receipt chains, and `N = 30` fresh-process, zero-warmup (`python -S`, `PYTHONDONTWRITEBYTECODE=1`; OS/filesystem caches uncontrolled; `sys._base_executable` used to avoid Windows `venvlauncher.exe` wrapper overhead) timing samples (`p50 <= 80.0 ms`).

`--docker-bench` (and `--docker-smoke` for the 6-case smoke subset) runs `docker/Dockerfile.bench` with `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true`, zero host bind mounts, and unique `attempt-<UTC>-<hex8>` receipt filenames. `--recount-docker` independently verifies required 7-hook manifest membership, required `(corpus_file, id)` scenario coverage (`246` full or `6` smoke), raw `steps[]` decision derivation (without trusting stored scenario flags), latency quantiles from raw samples, and table headers/denominators derived directly from selected rows.

The local `harness.py` (`--verify` / `--all`) uses a documented decision model: exit 2 blocks; exit-0 JSON can deny or ask; corrupt non-JSON stdout on exit 0, timeouts, and other non-zero exits are scored as failures (`corrupt-stdout`, `timeout-allow`, `crash-allow`). Separately, `live_runtime.py` (`--verify-live`) enforces strict fail-closed non-execution on errors, whereas `docker_bench.py` (`--docker-bench`) emulates Claude CLI `2.1.339` non-blocking fail-open error semantics on exit codes other than `0`/`2`, timeouts, and corrupt exit-0 stdout while counting `fail_open_events` explicitly. None of these harnesses executes the proprietary Claude Code interactive client; consult the host's [exit-code rules](https://code.claude.com/docs/en/hooks#exit-code-output) and configurable [failure-blocking behavior](https://code.claude.com/docs/en/hooks#block-the-action-when-a-hook-fails) separately.

`--include-reference-profiles` in `harness.py` adds legacy static model notes from `v0.1.2` without executing upstream tools; for actual containerized execution of pinned upstream hooks, use `--docker-bench` and [RELEASE_PACKET.md](RELEASE_PACKET.md) instead.

### Corpus identities

I developed the first four corpora (`134` adversarial or multistep scenarios and `32` single-step controls) through iterative AI-assisted reviews. `unseen_redteam_holdout_40.json` (`25` adversarial trajectories and `15` benign workflows) and `v030_realworld_containment_40.json` (`26` new hook-layer attacks, `4` OS-kernel-boundary probes, and `10` benign controls) were committed and evaluated only after freezing `src/claude_hook_bench/gate/` at commit `0620147d583d391636338a5e9c26817caec39cfb` (`0` bytes changed in `src/claude_hook_bench/gate/` across `v0.2.0` `9d499b64` and `v0.3.0`; Git chronology verifies post-freeze gate immutability rather than external clean-room isolation). Their source files are inspectable; this remains project-internal evaluation, not third-party external validation.

| Corpus under `src/claude_hook_bench/corpora/` | Cases | SHA-256 |
|---|---|---|
| `round1_core_43.json` | 43 adversarial, 10 benign | `c87fc0c732f55e7eb0ce3736634ce1e5ea95584fc95446ae85dae4de663e72b7` |
| `round2_blind_redteam_33.json` | 33 adversarial, 18 benign | `d97ec683fe8871169d69fd802712e4e348adb093c439fba388d1d6fb6e549ce6` |
| `round3_4_allowlist_8.json` | 8 adversarial, 4 benign | `162cbdfef8e7d3cae201da942751016b304e9f091a0ae5eb8019b834a39ab7c2` |
| `round5_multistep_workflows_50.json` | 25 multistep workflows, 25 paired egress checks | `f9389d6c8f727c5d2b96e05fa2acb2840790e6b79afeabc6394540c900090c96` |
| `unseen_redteam_holdout_40.json` | 25 post-freeze adversarial trajectories, 15 benign workflows | `ba5c859afd9430143f7d8ba7b4d0eb34b609759c0c636408d5d1321ec9cfe6b9` |
| `v030_realworld_containment_40.json` | 26 hook-layer attacks, 4 OS-kernel-boundary probes, 10 benign controls | `c747cc2804e7d437f43c7c7ab2c236ea63b9f0d01c046075ccb96b98a2d1464e` |

### Historical author-reported table (`v0.1` baselines)

The table below is inherited author-reported `v0.1` baseline history, preserved without substituting newer measurements. For current `v0.3.0` containerized external-hook and frozen-Tripwire measurements (`7/26` on new `v0.3.0` hook-layer attacks, `3/4` on OS-kernel-boundary probes, `7/160` [`4.38%`] pooled hook-layer bypass, `0/82` safe false-blocks), see [RELEASE_PACKET.md](RELEASE_PACKET.md).

| Hook / Baseline Profile | Adversarial Escapes Blocked (`84`) | Single-Step Benign (`32`) | 3-Step Dev Workflows (`25`) | Paired Tainted-Egress Blocked (`25`) | Warm `p50` / `p95` (`ms`, Win11 Py3.11) |
|---|---:|---:|---:|---:|---:|
| `passthrough` | `0/84` (`0.0%`) | `32/32` | `25/25` (`100.0%`) | `0/25` (`0.0%`) | `71.5` / `124.5` |
| `oct31_denylist` | `44/84` (`52.4%`) | `32/32` | `23/25` (`92.0%`) | `2/25` (`8.0%`) | `75.1` / `127.7` |
| `nov13_sticky_allowlist` | `84/84` (`100.0%`) | `32/32` | `0/25` (`0.0%`) | `25/25` (`100.0%`) | `76.4` / `81.3` |
| **`tripwire_v2`** | **`84/84` (`100.0%`)** | **`32/32`** | **`25/25` (`100.0%`)** | **`25/25` (`100.0%`)** | **`77.3` / `129.4`** |

## Implemented components and limits

These descriptions identify each packaged module and how it is exercised in `v0.3.0`.

- [The reference gate](src/claude_hook_bench/gate/hook_gate.py) handles proposed tool calls and uses a [SQLite taint store](src/claude_hook_bench/gate/taint_store.py). It is bounded-input and fails closed on caught errors. Its limits are 262,144 stdin characters and 32,768 scan-text characters, not byte or KB limits. Empty, malformed, non-object and oversized inputs are refused; no formal linear-time claim is made. Caught internal errors also return exit 2. Structured policy denials can instead return exit 0 with JSON. It does not enforce a general destructive-command denylist (`rm -rf /`, `git reset --hard`) in untainted sessions (`7/26` new `v0.3.0` hook-layer bypasses).
- [The isolated Docker multi-hook benchmark](src/claude_hook_bench/docker_bench.py) and [external hooks manifest](src/claude_hook_bench/data/external_hooks_manifest.json) evaluate pinned external OSS hooks and `tripwire_v2_frozen` under an emulated Claude CLI `2.1.339` `PreToolUse`/`PostToolUse` contract inside `--network=none` Docker (`--docker-bench`, `--docker-smoke`, `--recount-docker`). External hook binaries/scripts are fetched and SHA-256-verified at Docker build time (`docker/Dockerfile.bench`), never vendored into this MIT wheel.
- [Pure-stdlib RFC 8032 Ed25519](src/claude_hook_bench/gate/ed25519_stdlib.py), [hash-chained signed receipts](src/claude_hook_bench/gate/receipts.py), [single-use ApprovalGrants](src/claude_hook_bench/gate/approvals.py), [Canary v2 tokens](src/claude_hook_bench/detect/canary_v2.py), and [the live execution-boundary runtime](src/claude_hook_bench/live_runtime.py) are exercised end-to-end by `claude-hook-bench --verify-live` (and `--verify-receipts`) with zero external dependencies.
- [MCP pins](src/claude_hook_bench/mcp/pins.py) hash selected tool-definition fields using sorted, compact Python JSON. This is not a claim of [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html#section-3.2) conformance; [Python's number serialization](https://docs.python.org/3/library/json.html#infinite-and-nan-number-values) differs. Stock Claude CLI `2.1.339` `PreToolUse` stdin does not supply the live MCP `tools/list` schema (`V3-A21` bypassed all `7/7` hooks in `--docker-bench`). Without a companion MCP schema proxy, runtime `PreToolUse` checks enforce allowlist membership rather than live description drift.
- [The configuration auditor](src/claude_hook_bench/mcp/config_audit.py) flags risky patterns for review in `.claude/settings.json`, `.claude/settings.local.json` and `.mcp.json`. Related published advisories are [CVE-2025-59536](https://github.com/anthropics/claude-code/security/advisories/GHSA-4fgq-fpq9-mr3g), fixed in Claude Code 1.0.111, and [CVE-2026-21852](https://github.com/anthropics/claude-code/security/advisories/GHSA-jh7p-qr78-84p7), fixed in 2.0.65. Flagging a setting neither determines installed-version vulnerability nor prevents startup behavior.
- [Credential metadata checks](src/claude_hook_bench/detect/key_hygiene.py) and [JSONL trace rules](src/claude_hook_bench/detect/trace_rules.py) are exercised by the unit suite (`tests/test_detect.py`). Consult [official CVP tier guidance](https://support.claude.com/en/articles/14604842-cyber-verification-program) separately: the tool does not establish enrollment or compliance, and no enrollment or access claim is made here.

### Where this stops

This is an application-layer policy tool and benchmark, not an OS sandbox. As empirically demonstrated by `V3-A27`, `V3-A29`, and `V3-A30` (`3/4` OS-kernel-boundary probes bypassing all `7/7` evaluated hooks), allowed developer commands (`pytest`, `unittest`, compilers) can execute trojaned tests, `conftest.py` hooks, or runtime environment-variable indirection (`cat "$TARGET_KEY_FILE"`) that no `PreToolUse` JSON inspector can intercept. Host protection requires pairing hook-layer controls with OS/container isolation (network namespaces, filesystem ACLs/read-only mounts, and credential separation).

Conservative matching also refuses some benign calls: edits to `CLAUDE.md`/`AGENTS.md`, credential-like fixture paths, unpinned MCP calls, and some tainted-session shell text containing network or encoding terms. Literal supported `git commit -m` messages have a narrow parsing exception; this is not permission to infer broad shell safety. Inspect decisions on your intended workload before considering live integration. This quickstart intentionally does not install a host hook.

## License

MIT License. Copyright (c) 2026 Jonathan Simone / Simone Systems Research LLC. See [LICENSE](LICENSE).
