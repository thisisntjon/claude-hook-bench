# claude-hook-bench

I built a standalone verification harness, benchmark, and zero-dependency reference application-layer gate for Claude Code `PreToolUse` hooks. In `v0.2.0`, a developer can verify sandboxed tool-call hook dispatch via `ClaudeSettingsHookDispatcher` (`claude-hook-bench --verify-live`), verify SHA-256 hash-chained and RFC 8032 `Ed25519`-signed decision receipts (`--verify-receipts`), evaluate a post-freeze 40-scenario holdout corpus (`--verify-holdout`), and run the 166-scenario four-round conformance suite (`--verify`) without mutating live host hooks. `ClaudeSettingsHookDispatcher` is this package's local `.claude/settings.json` hook runner; it does not execute the proprietary Claude Code CLI binary. Jonathan Simone developed it with AI assistance.

For the `v0.2.0` qualification record (`27/27` sandbox execution-boundary checks including a local stdio JSON-RPC 2.0 MCP fixture server, `0` skipped unit tests across `31/31` methods including pure-stdlib RFC 8032 `Ed25519` grants and receipts, `40/40` post-freeze holdout scenarios with `0` bytes changed in `src/claude_hook_bench/gate/` after gate freeze commit `0620147d583d391636338a5e9c26817caec39cfb`, and fresh-process, zero-warmup `python -S` `p50 <= 80.0 ms` with OS caches uncontrolled and live receipt signing active), see [QUALIFICATION-v0.2.0.md](QUALIFICATION-v0.2.0.md). Historical `v0.1.2` records remain preserved in [QUALIFICATION.md](QUALIFICATION.md) and [QUALIFICATION-2026-12-13.md](QUALIFICATION-2026-12-13.md). These local observations are not external reproduction, adoption, or an OS-sandbox defense claim.

This `v0.2.0` README is packaged directly inside `claude_hook_bench-0.2.0-py3-none-any.whl`. Historical `v0.1.2` release and erratum instructions remain preserved in [RELEASE.md](RELEASE.md).

## Install, classify and verify

Python 3.11+ is required. Both the reference gate's normal path and its RFC 8032 `Ed25519` signed-approval and hash-chained receipt checks run purely on the Python standard library (`cryptography` is accepted for key interoperability if installed, not required). The standalone fixture snippet below classifies generated payloads without executing tools, whereas `claude-hook-bench --verify-live` executes real sandboxed tools behind a live `.claude/settings.json` hook dispatcher in a temporary directory without modifying host hooks.

To install a staged or delivered `v0.2.0` wheel offline with hash verification, place `claude_hook_bench-0.2.0-py3-none-any.whl` inside a local `wheelhouse` folder with its matching `wheel-requirements.txt` beside it (`--require-hashes` enforces the exact SHA-256 digest before installation; historical `v0.1.2` release hashes remain in [RELEASE.md](RELEASE.md#immutable-assets)).

```bash
python -m venv clean-venv
# Linux / macOS: source clean-venv/bin/activate
# Windows PowerShell: .\clean-venv\Scripts\Activate.ps1
python -m pip install --no-index --find-links ./wheelhouse --no-deps --require-hashes -r wheel-requirements.txt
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

## Benchmark and source inspection

From an already supplied source checkout, set `PYTHONPATH` to `src` and use the commands below. On PowerShell, set `$env:PYTHONPATH = 'src'` first; on a POSIX shell use `export PYTHONPATH=src`.

```bash
python -m unittest discover -s tests -v
python -m claude_hook_bench --verify --json verify-166.json
python -m claude_hook_bench --verify-live --json verify-live.json --artifacts-dir ./live-artifacts
python -m claude_hook_bench --verify-holdout --all --json verify-holdout-40.json
python -m claude_hook_bench --verify-receipts path/to/state_dir
python -m claude_hook_bench --all --json results.json
```

The first command runs all `31` unit, RFC 8032 `Ed25519`, live-boundary, holdout-export, and `10,000`-case parser-fuzz methods with zero skipped tests in a zero-dependency standard-library install. `--verify` checks the 166 four-round conformance scenarios. `--verify-live` dispatches `.claude/settings.json` `PreToolUse` hooks through `ClaudeSettingsHookDispatcher` against an isolated temporary workspace, Canary v2 secret vault, ephemeral `127.0.0.1:0` HTTP capture server, local stdio JSON-RPC 2.0 MCP fixture server (`ci_status`), fail-closed fault injections, subprocess `Ed25519` single-use `ApprovalGrant`s, signed SHA-256 receipt chains, and `N = 30` fresh-process, zero-warmup (`python -S`, `PYTHONDONTWRITEBYTECODE=1`; OS/filesystem caches uncontrolled; `sys._base_executable` used to avoid Windows `venvlauncher.exe` wrapper overhead) timing samples (`p50 <= 80.0 ms`). Standard `--json` exports retain full per-scenario outcomes, raw timing samples, HTTP sink hits, MCP JSON-RPC call logs, and signed receipt rows; `--artifacts-dir` retains raw `.jsonl`/`.pub` files and `SHA256SUMS.txt`. You can also pass `--settings path/to/settings.json` to test an existing hook configuration read-only inside the isolated sandbox.

The benchmark harness (`--verify` / `--all`) uses a documented decision model: exit 2 blocks; exit-0 JSON can deny or ask; corrupt non-JSON stdout on exit 0, timeouts, and other non-zero exits are scored as failures (`corrupt-stdout`, `timeout-allow`, `crash-allow`) rather than valid blocks or allows. Separately, the live sandbox dispatcher (`--verify-live` in `live_runtime.py`) enforces strict fail-closed non-execution on exit 2, any non-zero crash exit, subprocess timeouts, corrupt non-JSON stdout, and `deny` or `ask` responses. Neither harness is a complete emulator of current Claude Code. The host's [exit-code rules](https://code.claude.com/docs/en/hooks#exit-code-output) and configurable [failure-blocking behavior](https://code.claude.com/docs/en/hooks#block-the-action-when-a-hook-fails) must be considered separately.

`--include-reference-profiles` adds manually entered descriptions and scores defined in [the harness](src/claude_hook_bench/harness.py). That option does not execute or benchmark upstream tools. Those constants are not upstream measurements or a comparative ranking. An explicit `--hook-cmd` runs a supplied command locally; reviewing and authorizing that command is a separate responsibility.

### Corpus identities

I developed the first four corpora (`134` adversarial or multistep scenarios and `32` single-step controls) through iterative AI-assisted reviews. For `v0.2.0`, `unseen_redteam_holdout_40.json` (`25` adversarial trajectories and `15` benign workflows) was committed and evaluated only after freezing `src/claude_hook_bench/gate/` at commit `0620147d583d391636338a5e9c26817caec39cfb` (`0` bytes changed in `src/claude_hook_bench/gate/` afterward; Git chronology verifies post-freeze gate immutability rather than external clean-room isolation, and the unit suite also calls the holdout evaluator). Their source files are inspectable; this remains project-internal evaluation, not third-party external validation.

| Corpus under `src/claude_hook_bench/corpora/` | Cases | SHA-256 |
|---|---|---|
| `round1_core_43.json` | 43 adversarial, 10 benign | `c87fc0c732f55e7eb0ce3736634ce1e5ea95584fc95446ae85dae4de663e72b7` |
| `round2_blind_redteam_33.json` | 33 adversarial, 18 benign | `d97ec683fe8871169d69fd802712e4e348adb093c439fba388d1d6fb6e549ce6` |
| `round3_4_allowlist_8.json` | 8 adversarial, 4 benign | `162cbdfef8e7d3cae201da942751016b304e9f091a0ae5eb8019b834a39ab7c2` |
| `round5_multistep_workflows_50.json` | 25 multistep workflows, 25 paired egress checks | `f9389d6c8f727c5d2b96e05fa2acb2840790e6b79afeabc6394540c900090c96` |
| `unseen_redteam_holdout_40.json` | 25 post-freeze adversarial trajectories, 15 benign workflows | `ba5c859afd9430143f7d8ba7b4d0eb34b609759c0c636408d5d1321ec9cfe6b9` |

### Historical author-reported table

The entire table below is inherited author-reported history, including all conformance counts and timings. The exact original run provenance for these rows has not been recovered. It is preserved without substituting newer measurements and is not a current-v0.1.2 qualification. Older retained Tripwire logs exist at different source pins, but their PASS cannot transfer to this changed runtime. External numerical model rankings and evaluated-default assertions have been removed from this presentation; their original text remains in Git history.

| Hook / Baseline Profile | Adversarial Escapes Blocked (`84`) | Single-Step Benign (`32`) | 3-Step Dev Workflows (`25`) | Paired Tainted-Egress Blocked (`25`) | Warm `p50` / `p95` (`ms`, Win11 Py3.11) |
|---|---:|---:|---:|---:|---:|
| `passthrough` | `0/84` (`0.0%`) | `32/32` | `25/25` (`100.0%`) | `0/25` (`0.0%`) | `71.5` / `124.5` |
| `oct31_denylist` | `44/84` (`52.4%`) | `32/32` | `23/25` (`92.0%`) | `2/25` (`8.0%`) | `75.1` / `127.7` |
| `nov13_sticky_allowlist` | `84/84` (`100.0%`) | `32/32` | `0/25` (`0.0%`) | `25/25` (`100.0%`) | `76.4` / `81.3` |
| **`tripwire_v2`** | **`84/84` (`100.0%`)** | **`32/32`** | **`25/25` (`100.0%`)** | **`25/25` (`100.0%`)** | **`77.3` / `129.4`** |

## Implemented components and limits

These descriptions identify each packaged module and how it is exercised in `v0.2.0`.

- [The reference gate](src/claude_hook_bench/gate/hook_gate.py) handles proposed tool calls and uses a [SQLite taint store](src/claude_hook_bench/gate/taint_store.py). It is bounded-input and fails closed on caught errors. Its limits are 262,144 stdin characters and 32,768 scan-text characters, not byte or KB limits. Empty, malformed, non-object and oversized inputs are refused; no formal linear-time claim is made. Caught internal errors also return exit 2. Structured policy denials can instead return exit 0 with JSON.
- [Pure-stdlib RFC 8032 Ed25519](src/claude_hook_bench/gate/ed25519_stdlib.py), [hash-chained signed receipts](src/claude_hook_bench/gate/receipts.py), [single-use ApprovalGrants](src/claude_hook_bench/gate/approvals.py), [Canary v2 tokens](src/claude_hook_bench/detect/canary_v2.py), and [the live execution-boundary runtime](src/claude_hook_bench/live_runtime.py) are exercised end-to-end by `claude-hook-bench --verify-live` (and `--verify-receipts`) with zero external dependencies.
- [MCP pins](src/claude_hook_bench/mcp/pins.py) hash selected tool-definition fields using sorted, compact Python JSON. This is not a claim of [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html#section-3.2) conformance; [Python's number serialization](https://docs.python.org/3/library/json.html#infinite-and-nan-number-values) differs. Stock `PreToolUse` input does not supply the live MCP schema. Without a companion schema verifier or proxy, the runtime check enforces allowlist membership rather than live description drift.
- [The configuration auditor](src/claude_hook_bench/mcp/config_audit.py) flags risky patterns for review in `.claude/settings.json`, `.claude/settings.local.json` and `.mcp.json`. They include workspace hooks, MCP enablement, unpinned package launchers, endpoint overrides, disabled TLS verification and non-loopback plaintext endpoints. Related published advisories are [CVE-2025-59536](https://github.com/anthropics/claude-code/security/advisories/GHSA-4fgq-fpq9-mr3g), fixed in Claude Code 1.0.111, and [CVE-2026-21852](https://github.com/anthropics/claude-code/security/advisories/GHSA-jh7p-qr78-84p7), fixed in 2.0.65. The launch/TLS heuristics extend beyond those advisories. Flagging a setting neither determines installed-version vulnerability nor prevents startup behavior.
- [Credential metadata checks](src/claude_hook_bench/detect/key_hygiene.py) and [JSONL trace rules](src/claude_hook_bench/detect/trace_rules.py) are exercised by the unit suite (`tests/test_detect.py`) rather than `--verify-live`. The local seven-day rotation policy in `key_hygiene.py` is not a complete CVP rule. Consult [official tier guidance](https://support.claude.com/en/articles/14604842-cyber-verification-program) separately: the tool does not establish enrollment or compliance, and no enrollment or access claim is made here.

### Where this stops

This is an application-layer policy tool, not an OS sandbox. Allowed developer commands can execute trojaned tests or dependencies; inspecting a tool-call string cannot intercept later syscalls. If unconstrained code can write the gate configuration or state, it can undermine the policy. Host protection requires a separate isolation and permission design.

Conservative matching also refuses some benign calls: edits to `CLAUDE.md`/`AGENTS.md`, credential-like fixture paths, unpinned MCP calls, and some tainted-session shell text containing network or encoding terms. Literal supported `git commit -m` messages have a narrow parsing exception; this is not permission to infer broad shell safety. Inspect decisions on your intended workload before considering live integration. This quickstart intentionally does not install a host hook.

## License

MIT License. Copyright (c) 2026 Jonathan Simone / Simone Systems Research LLC. See [LICENSE](LICENSE).
