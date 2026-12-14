# claude-hook-bench

I built a standalone verification harness, benchmark, and zero-dependency reference application-layer gate for Claude Code `PreToolUse` hooks. In `v0.2.0`, a developer can verify real tool-call hook execution inside an isolated sandbox (`claude-hook-bench --verify-live`), verify SHA-256 hash-chained and RFC 8032 `Ed25519`-signed decision receipts (`--verify-receipts`), evaluate a post-freeze 40-scenario unseen holdout corpus (`--verify-holdout`), and run the 166-scenario four-round conformance suite (`--verify`) without mutating live host hooks. Jonathan Simone developed it with AI assistance.

For the `v0.2.0` qualification record (`27/27` live execution-boundary checks, `0` skipped unit tests across `31/31` methods including pure-stdlib RFC 8032 `Ed25519` grants and receipts, `40/40` post-freeze holdout scenarios with `0` bytes changed in `src/claude_hook_bench/gate/` after gate freeze commit `0620147d583d391636338a5e9c26817caec39cfb`, and fresh-process `python -S` `p50 <= 80.0 ms` with live receipt signing), see [QUALIFICATION-v0.2.0.md](QUALIFICATION-v0.2.0.md). Historical `v0.1.2` records remain preserved in [QUALIFICATION.md](QUALIFICATION.md) and [QUALIFICATION-2026-12-13.md](QUALIFICATION-2026-12-13.md). These local observations are not external reproduction, adoption, or an OS-sandbox defense claim.

This source documentation corrects the original v0.1.2 README. The runtime wheel and tag remain unchanged, including the older README embedded in wheel metadata. [Release and erratum instructions](RELEASE.md) identify the exact runtime, fixed delivery targets and checks required before relying on a download.

## Install, classify and inspect

Python 3.11+ is required. The reference gate's normal path uses the standard library; the optional signed-approval feature has a separate dependency. The example below classifies generated payloads, not actual tool executions, and does not modify live hooks.

The fixed delivery targets are the [v0.1.2 wheel](https://github.com/thisisntjon/claude-hook-bench/releases/download/v0.1.2/claude_hook_bench-0.1.2-py3-none-any.whl) and accompanying [wheel-requirements.txt](https://github.com/thisisntjon/claude-hook-bench/releases/download/v0.1.2/wheel-requirements.txt). These links depend on the publisher completing delivery and verifying HTTP responses and hashes; their presence is not a live-availability claim. Once delivered, place the exact wheel in a local `wheelhouse` folder and the requirements file beside that folder. The requirements file is a separate asset, not part of the wheel. Check the [expected hashes](RELEASE.md#immutable-assets) before installation.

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
python -m claude_hook_bench --verify
python -m claude_hook_bench --verify-live
python -m claude_hook_bench --verify-holdout --all
python -m claude_hook_bench --verify-receipts path/to/state_dir
python -m claude_hook_bench --all --json results.json
```

The first command runs all `31` unit, RFC 8032 `Ed25519`, live-boundary, and `10,000`-case parser-fuzz methods with zero skipped tests in a zero-dependency standard-library install. `--verify` checks the 166 four-round conformance scenarios. `--verify-live` dispatches real `.claude/settings.json` `PreToolUse` hooks against an isolated temporary workspace, Canary v2 secret vault, ephemeral `127.0.0.1:0` HTTP capture server, fail-closed fault injections, subprocess `Ed25519` single-use `ApprovalGrant`s, signed SHA-256 receipt chains, and `N = 30` (`0` warmups, `PYTHONDONTWRITEBYTECODE=1`) fresh-process latency (`p50 <= 80.0 ms`). You can also pass `--settings path/to/settings.json` to test an existing hook configuration read-only inside the isolated sandbox.

The harness uses a documented decision model: exit 2 blocks; exit-0 JSON can deny or ask; timeouts and other exits are treated as allowing errors. It is not a complete emulator of current Claude Code. The host's [exit-code rules](https://code.claude.com/docs/en/hooks#exit-code-output) and configurable [failure-blocking behavior](https://code.claude.com/docs/en/hooks#block-the-action-when-a-hook-fails) must be considered separately.

`--include-reference-profiles` adds manually entered descriptions and scores defined in [the harness](src/claude_hook_bench/harness.py). That option does not execute or benchmark upstream tools. Those constants are not upstream measurements or a comparative ranking. An explicit `--hook-cmd` runs a supplied command locally; reviewing and authorizing that command is a separate responsibility.

### Corpus identities

I developed these four corpora through iterative AI-assisted reviews. Their source files are inspectable; this is author-directed review, not external validation or evidence that reviewer contexts were independent. The files contain 134 adversarial or multistep scenarios and 32 single-step controls.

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

These descriptions identify code to inspect; they do not imply that every capability was exercised by the six-check workflow.

- [The reference gate](src/claude_hook_bench/gate/hook_gate.py) handles proposed tool calls and uses a [SQLite taint store](src/claude_hook_bench/gate/taint_store.py). It is bounded-input and fails closed on caught errors. Its limits are 262,144 stdin characters and 32,768 scan-text characters, not byte or KB limits. Empty, malformed, non-object and oversized inputs are refused; no formal linear-time claim is made. Caught internal errors also return exit 2. Structured policy denials can instead return exit 0 with JSON.
- [MCP pins](src/claude_hook_bench/mcp/pins.py) hash selected tool-definition fields using sorted, compact Python JSON. This is not a claim of [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html#section-3.2) conformance; [Python's number serialization](https://docs.python.org/3/library/json.html#infinite-and-nan-number-values) differs. Stock `PreToolUse` input does not supply the live MCP schema. Without a companion schema verifier or proxy, the runtime check enforces allowlist membership rather than live description drift.
- [The configuration auditor](src/claude_hook_bench/mcp/config_audit.py) flags risky patterns for review in `.claude/settings.json`, `.claude/settings.local.json` and `.mcp.json`. They include workspace hooks, MCP enablement, unpinned package launchers, endpoint overrides, disabled TLS verification and non-loopback plaintext endpoints. Related published advisories are [CVE-2025-59536](https://github.com/anthropics/claude-code/security/advisories/GHSA-4fgq-fpq9-mr3g), fixed in Claude Code 1.0.111, and [CVE-2026-21852](https://github.com/anthropics/claude-code/security/advisories/GHSA-jh7p-qr78-84p7), fixed in 2.0.65. The launch/TLS heuristics extend beyond those advisories. Flagging a setting neither determines installed-version vulnerability nor prevents startup behavior.
- [Credential metadata checks](src/claude_hook_bench/detect/key_hygiene.py) inspect expiry, rotation, scope and inline secrets using configurable local policy defaults. The local seven-day policy is not a complete CVP rule. Consult [official tier guidance](https://support.claude.com/en/articles/14604842-cyber-verification-program) separately: the tool does not establish enrollment or compliance. No enrollment or access claim is made here.
- [Trace rules](src/claude_hook_bench/detect/trace_rules.py), [canary primitives](src/claude_hook_bench/detect/canary_v2.py) and [optional signed approvals](src/claude_hook_bench/gate/approvals.py) are included for source inspection. The current workflow qualification did not exercise them.

### Where this stops

This is an application-layer policy tool, not an OS sandbox. Allowed developer commands can execute trojaned tests or dependencies; inspecting a tool-call string cannot intercept later syscalls. If unconstrained code can write the gate configuration or state, it can undermine the policy. Host protection requires a separate isolation and permission design.

Conservative matching also refuses some benign calls: edits to `CLAUDE.md`/`AGENTS.md`, credential-like fixture paths, unpinned MCP calls, and some tainted-session shell text containing network or encoding terms. Literal supported `git commit -m` messages have a narrow parsing exception; this is not permission to infer broad shell safety. Inspect decisions on your intended workload before considering live integration. This quickstart intentionally does not install a host hook.

## License

MIT License. Copyright (c) 2026 Jonathan Simone / Simone Systems Research LLC. See [LICENSE](LICENSE).
