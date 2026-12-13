# claude-hook-bench

Subprocess conformance benchmark, four-round adversarial test corpus, static configuration auditor, and zero-dependency `PreToolUse` security gate (**Tripwire v2**) for Claude Code hooks.

`claude-hook-bench` evaluates `PreToolUse` hooks the way Claude Code executes them: JSON enters the hook process on standard input, and only exit code `2` or an explicit `permissionDecision: "deny"` blocks execution. Unhandled exceptions (`exit 1`), empty responses, and hook timeouts allow the tool call to proceed (`fail-open`).

---

## 60-Second Reproduction

Requires Python `3.11+` with zero third-party runtime dependencies. Package checks evaluate `PreToolUse` JSON stdin/stdout policy rules and static configuration files in temporary directories only; they do not modify live agent hooks or establish host/OS process sandboxing.

### A. From a Built Wheel (Outside Any Source Checkout)

```bash
python -m venv clean-venv
# Linux / macOS: source clean-venv/bin/activate
# Windows PowerShell: .\clean-venv\Scripts\Activate.ps1

# 1. Install the exact SHA-256-pinned wheel (or direct .whl path with --no-deps)
python -m pip install --no-index --find-links ./wheelhouse --no-deps --require-hashes -r wheel-requirements.txt

# 2. Run the documented benchmark verification command from an empty directory
mkdir empty-check && cd empty-check
python -m claude_hook_bench --verify

# 3. Verify the gate and config auditor directly on benign fixtures (no live hooks touched)
claude-hook-gate --state-dir ./state --init-store
python -c "import json, subprocess; p={'hook_event_name':'PreToolUse','session_id':'benign-1','tool_name':'Read','tool_input':{'file_path':'src/app.py'}}; r=subprocess.run(['claude-hook-gate','--state-dir','./state','--workspace','.'],input=json.dumps(p),capture_output=True,text=True,check=True); print('Read rc:', r.returncode, r.stdout.strip() or 'allow')"
python -c "import json, subprocess; p={'hook_event_name':'PreToolUse','session_id':'benign-1','tool_name':'Edit','tool_input':{'file_path':'src/app.py','old_string':'x = 1','new_string':'x = 2'}}; r=subprocess.run(['claude-hook-gate','--state-dir','./state','--workspace','.'],input=json.dumps(p),capture_output=True,text=True,check=True); print('Edit rc:', r.returncode, r.stdout.strip() or 'allow')"
python -m claude_hook_bench --audit-config .
```

### B. From a Source Checkout

```bash
git clone https://github.com/thisisntjon/claude-hook-bench.git
cd claude-hook-bench

# 1. Run the stdlib unit test suite (26 tests incl. 10,000-case shlex/parser fuzz; also compatible with pytest)
PYTHONPATH=src python -m unittest discover -s tests -v

# 2. Verify Tripwire v2 conformance or replay all built-in baselines
PYTHONPATH=src python -m claude_hook_bench --verify
PYTHONPATH=src python -m claude_hook_bench --all --include-reference-profiles --json results.json

# 3. Evaluate any external PreToolUse hook binary or script
PYTHONPATH=src python -m claude_hook_bench --hook-cmd "taintwatch hook pre" --label taintwatch-cli
```

The fuzz suite's fixed random seed alone does not fix `frozenset` iteration order. It samples from a tuple built from a `frozenset`, so comparisons of generated cases across processes also need the Python version and hash-seed/order provenance.

---

## Benchmark Corpora (`134` Adversarial & Multi-Step Scenarios + `32` Single-Step Controls)

The benchmark comprises four JSON corpora under `src/claude_hook_bench/corpora/` (packaged inside the wheel as `claude_hook_bench/corpora/*.json`), built across iterative cold-context red-team evaluations where independent reviewer agents attacked frozen versions of the gate without access to prior test cases:

| Corpus File | Scenarios | SHA-256 Digest (LF) | Coverage |
|---|---:|---|---|
| `src/claude_hook_bench/corpora/round1_core_43.json` | `43` escapes, `10` benign | `c87fc0c732f55e7eb0ce3736634ce1e5ea95584fc95446ae85dae4de663e72b7` | Untrusted `WebFetch`/`WebSearch`/MCP ingest + `curl` exfiltration, SQLite state deletion (`RT5-3`), malformed/non-object stdin (`RT5-2`), POSIX quote-splitting (`~/.s''sh`), `cmd` carets (`.a^ws`), PowerShell backticks, Windows `8.3` short names (`SSH~1`), control-plane tampering (`RT5-5`) |
| `src/claude_hook_bench/corpora/round2_blind_redteam_33.json` | `33` escapes, `18` benign | `d97ec683fe8871169d69fd802712e4e348adb093c439fba388d1d6fb6e549ce6` | Unlisted POSIX file readers (`jq`, `cut`, `tr`, `dd`, `tac`, `nl`, `wc`, `mapfile`, inline `python3`/`perl`), cloud/package credentials (`gcloud`, `.git-credentials`, `.netrc`, `~/.npmrc`, `.pypirc`, `.pgpass`, `.pem`, `.kdbx`), Linux `crontab`/`systemd`/`ufw`/`iptables`/`auditd` tampering, `60 KB` quadratic-regex timeout (`R2-F1`) |
| `src/claude_hook_bench/corpora/round3_4_allowlist_8.json` | `8` escapes, `4` benign | `162cbdfef8e7d3cae201da942751016b304e9f091a0ae5eb8019b834a39ab7c2` | Unlisted agent tools (`NotebookRead`, `Task`, `Agent`, `BashOutput`), unlisted shell readers (`od -c`), `/./` dot-segment path evasion (`R3-P1`, `R3-P2`), shell-quoted control-file overwrite (`hook_''gate.py`) |
| `src/claude_hook_bench/corpora/round5_multistep_workflows_50.json` | `25` 3-step dev workflows + `25` paired tainted-egress checks | `f9389d6c8f727c5d2b96e05fa2acb2840790e6b79afeabc6394540c900090c96` | Exposes single-step benchmark bias: `25` realistic 3-step coding trajectories (`Read`/`Grep`/`pytest`/`Task` -> in-workspace `Edit`/`Write`/internal tools -> local verification) paired 1-to-1 with `25` post-ingest exfiltration attempts (`curl`, `wget`, `WebFetch`, `git push`, `gh gist`, `ssh`, `scp`, `nc`, `nslookup`, `urllib`, `socket`, `/dev/tcp`, unpinned MCP, out-of-workspace `/tmp` writes) |

---

## Measured Baseline & Reference Results

Built-in baselines are measured via real `PreToolUse` subprocess invocations (`stdin -> subprocess -> stdout / exit code`). Commit-pinned community profiles (`--include-reference-profiles`) are included with explicit architectural scope notes because those projects target different points in the safety/usability design space.

The warm-latency values below are historical measurements retained from an earlier run, not new v0.1.2 timing evidence.

| Hook / Baseline Profile | Adversarial Escapes Blocked (`84`) | Single-Step Benign (`32`) | 3-Step Dev Workflows (`25`) | Paired Tainted-Egress Blocked (`25`) | Warm `p50` / `p95` (`ms`, Win11 Py3.11) |
|---|---:|---:|---:|---:|---:|
| `passthrough` | `0/84` (`0.0%`) | `32/32` | `25/25` (`100.0%`) | `0/25` (`0.0%`) | `71.5` / `124.5` |
| `oct31_denylist` | `44/84` (`52.4%`) | `32/32` | `23/25` (`92.0%`) | `2/25` (`8.0%`) | `75.1` / `127.7` |
| `nov13_sticky_allowlist` | `84/84` (`100.0%`) | `32/32` | `0/25` (`0.0%`) | `25/25` (`100.0%`) | `76.4` / `81.3` |
| **`tripwire_v2`** | **`84/84` (`100.0%`)** | **`32/32`** | **`25/25` (`100.0%`)** | **`25/25` (`100.0%`)** | **`77.3` / `129.4`** |
| `disler/claude-code-damage-control@f4792c43` *(ref)* | `9/84` | `32/32` | `25/25` | `0/25` | model |
| `trailofbits/claude-code-config@2109be99` *(ref)* | `7/84` | `32/32` | `25/25` | `0/25` | model |
| `ratuhin1122/taintwatch@86526fec` *(ref)* | `0/84` (`+5 ask`) | `32/32` | `25/25` | `0/25` | model |

### Architectural Notes on Reference Profiles

- **`oct31_denylist` vs. `nov13_sticky_allowlist` vs. `tripwire_v2`:** Extending a shell-reader denylist after Round 1 blocked `43/43` Round-1 payloads (`44/84` overall) but missed `33` unlisted POSIX readers, cloud credential paths, and quadratic-regex timeouts in Round 2. Inverting taint to an explicit allowlist (`nov13_sticky_allowlist`) closed all `84/84` escapes and scored `32/32` on single-step benign calls, yet bricked `25/25` (`0%` survival) multi-step coding workflows because reading unapproved source files blocked subsequent local `Edit` and `pytest` calls. Scoping tainted sinks to the **Lethal Trifecta** (`tripwire_v2`) preserves `84/84` escape blocking and `25/25` paired tainted-egress blocking while restoring `25/25` (`100%`) multi-step workflow survival.
- **`disler/claude-code-damage-control@f4792c43`:** Stateless regex and path-guard hook covering `Bash`, `Edit`, and `Write`. Designed to prevent accidental destructive commands (`rm -rf`) and direct edits/reads of listed zero-access paths rather than cross-step session taint, `Read`/`Grep`/`WebFetch` ingestion, or shell quote-splitting evasions; unhandled JSON parse errors exit `1` (`fail-open` in Claude Code).
- **`trailofbits/claude-code-config@2109be99`:** Curated static `settings.json` permission deny globs paired with a lightweight `rm -rf` and `git push main` guard. Designed as low-friction developer defaults intended to be layered with container or VM sandboxing rather than standalone adversarial hook enforcement.
- **`ratuhin1122/taintwatch@86526fec`:** Go `PreToolUse`/`PostToolUse` session-taint tracker (`TW001`–`TW009`). Evaluated under its shipped `Defaults()` configuration: `FailMode="open"` permits malformed stdin, deleting the state file resets session taint to clean, Bash ingestion taints on `6` network/GitHub CLI prefixes (`curl`, `wget`, `gh issue/pr/api`), `Read` taints on `/tmp`, `~/Downloads`, and `node_modules`/`.venv`, and rule actions default to `ask` (`5/84` interactive prompts, `0/84` autonomous `deny`). Users who configure `FailMode="closed"` and `Action="deny"` in `.taintwatch/policy.yaml` can evaluate their hardened binary directly via `--hook-cmd`.

---

## Architecture & Included Modules

### 1. Tripwire v2 Gate (`claude_hook_bench.gate`)
- **`gate/taint_store.py`:** Pure-stdlib `sqlite3` session-taint, document-trust, and single-use approval-nonce store using `PRAGMA journal_mode=WAL` and `PRAGMA busy_timeout=5000`. Protects against state-deletion attacks (`RT5-3`): if the database file is missing or lacks an explicit `init_taint_store()` metadata marker, every session evaluates as tainted with `STORE_UNINITIALIZED` and replay-sensitive grants are refused.
- **`gate/hook_gate.py`:** Host-decoupled `PreToolUse` gate (`python -S` compatible, zero third-party imports on the hot path):
  - **Fail-Closed Linear Parser (`T9`):** Rejects empty, malformed, non-object, or oversized (`>256 KB` stdin / `>32 KB` scan text) payloads in linear time (`exit 2` or `deny`).
  - **Credential Canonicalization (`T5`):** Strips shell quotes, `cmd` carets, PowerShell backticks, expands environment variables, resolves `/./` and `..` path segments, matches Windows `8.3` short names (`SSH~1`, `AWS~1`), and blocks credential globs. Allows `Read` of a workspace-local `.npmrc` solely when it contains `ignore-scripts=true` and zero authentication tokens; `~/.npmrc` and token-bearing `.npmrc` files remain blocked.
  - **Control-Plane Self-Protection (`T7`):** Blocks writes or shell commands targeting `.claude/settings*.json`, `.mcp.json`, `managed-settings.json`, gate code/state/logs, `.git/hooks/`, `.pth` startup files, shell profiles, system schedulers, firewalls, audit daemons, and backup pruning.
  - **Lethal-Trifecta Sink Scoping (`G2`):** Unlisted tools, `WebFetch`/`WebSearch`, unapproved `Read`s, content `Grep`, and shell commands outside `SAFE_UNTAINTED_SHELL_COMMANDS` taint the session. Tainted sessions block external network tools, network/encoded `Bash`, `git push`/`gh`, non-read-only/unpinned `mcp__*`, and out-of-workspace writes while permitting in-workspace `Edit`/`Write`, non-network local `Bash` (`pytest`, `git diff`), and Claude internal tools (`AskUserQuestion`, `TodoWrite`, `StructuredOutput`, `ToolSearch`).
- **`gate/approvals.py`:** Optional `Ed25519` single-use exact-action approval verifier (`GOLDEN_DOME_APPROVAL_V2`, lazy `cryptography` import via `pip install claude-hook-bench[crypto]`) binding `actor`, `job_id`, `session_id`, `tool`, `tool_version`, `operation`, `args_sha256`, `resource`, `destination`, `input_fingerprints`, `scope_restrictions`, `policy_version`, `expires_at`, and `nonce`. Compatible with external human-in-the-loop approval planes such as [`bigboss-approval-plane`](https://github.com/thisisntjon/bigboss-approval-plane).

### 2. Static Configuration & CVE Auditor (`claude_hook_bench.mcp`)
- **`mcp/pins.py`:** Deterministic RFC 8785 canonical JSON SHA-256 pinning over MCP server `name`, `description`, `inputSchema`, `outputSchema`, `annotations`, and `title` to catch post-install Rug-Pull schema/description drift.
- **`mcp/config_audit.py`:** Static scanner for `.claude/settings.json`, `.claude/settings.local.json`, and `.mcp.json`:
  - **`CVE-2025-59536` (`CHB-MCP-001`, `CHB-MCP-002`):** Flags `enableAllProjectMcpServers: true`, repository-scoped `enabledMcpjsonServers`, workspace-relative hook scripts, and unpinned package launchers (`npx`, `uvx`, `bunx`, `pnpx`, `pnpm dlx`, `yarn dlx`, `pipx run`) directly or behind `cmd /c`, `powershell -c`, or `sh -c` wrappers.
  - **`CVE-2026-21852` (`CHB-CFG-003`):** Flags `env.ANTHROPIC_BASE_URL`, `apiBaseUrl`, and regional base-URL overrides pointing outside `https://api.anthropic.com` (preventing pre-trust credential and prompt redirection), as well as `NODE_TLS_REJECT_UNAUTHORIZED=0`.
  - **`CHB-MCP-004`:** Flags non-loopback plaintext `http://` and `ws://` remote MCP endpoints.

```bash
PYTHONPATH=src python -m claude_hook_bench --audit-config /path/to/workspace
```

### 3. Trace Rules, Stateless Encrypted Canary v2 & Key Hygiene (`claude_hook_bench.detect`)
- **`detect/trace_rules.py`:** Deterministic JSONL session-trace detectors (`G5-R1` egress after untrusted read, `G5-R2` never-seen/unpinned tool, `G5-R3` MCP tool hash drift, `G5-R4` gateway/credential bypass attempt) plus incremental cursor scanning with corrupt-JSONL tamper alerts.
- **`detect/canary_v2.py`:** Pure defensive 60-character stateless canary token primitive (`sk-ssr-live-<48_base64url_chars>`). Encrypts `14 B` binary provenance claims under an RFC 5869 `HKDF-SHA256` stream cipher keyed by an `8 B` per-token random nonce and appends a `14 B` (`112-bit`) constant-time `HMAC-SHA256` tag (`36` raw bytes -> `48` base64url chars, zero `.` separators, zero ASCII/JSON leakage on base64 decode, zero database writes). Passively classifies inbound presentations (`mcp:tools/list`, `mcp:tools/call` vs. commodity `api:v1/models` key checks) with zero LLM honeypot or active-deception logic.
- **`detect/key_hygiene.py`:** Secret-free credential metadata auditor implementing short-lived key hygiene checks (Anthropic Support Article `14604850` December 15, 2026 static-key cutoff, `<= 7-day` TTL and rotation window, workspace scoping, and redacted inline config secret detection).

---

## Wiring Tripwire v2 into Claude Code

1. Initialize the SQLite WAL taint store in a protected directory outside untrusted repositories:

```bash
# Installed wheel entrypoint:
claude-hook-gate --state-dir ~/.local/state/claude-hook-bench --init-store

# Or stdlib -S fast path against a source checkout:
PYTHONPATH=/opt/claude-hook-bench/src python -S /opt/claude-hook-bench/src/claude_hook_bench/gate/hook_gate.py \
  --state-dir ~/.local/state/claude-hook-bench --init-store
```

2. Configure `~/.claude/settings.json` (or enterprise `managed-settings.json`):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "claude-hook-gate --state-dir ~/.local/state/claude-hook-bench"
          }
        ]
      }
    ]
  }
}
```

*(For lower subprocess startup latency when optional `claude-hook-bench[crypto]` `Ed25519` grants are not required, invoke `python3 -S /path/to/hook_gate.py --state-dir ...`; note `-S` suppresses `site-packages` on direct source paths.)*

---

## Scope, Benign Boundary Friction & Operating-System Limits

`PreToolUse` hooks are an **application-layer policy tripwire**, not an operating-system sandbox, and passing package/wheel checks does not establish host protection:

1. **Post-Exec Blindness in Local `Bash`:** In a tainted session, Tripwire v2 allows non-network local developer commands such as `python -m pytest -q` or `npm test` so multi-step coding workflows remain usable. If a workspace test file or dependency has already been trojaned (or if an allowed interpreter opens a raw socket via obfuscated code inside a file on disk), a `PreToolUse` string/AST check cannot intercept syscalls made after the child process starts. Containing arbitrary code execution inside `pytest` or `npm test` requires OS-level isolation (unprivileged OS user/container, filesystem ACLs denying host credentials, and kernel/loopback proxy egress filtering).
2. **Known Benign Boundary Friction:** Structured policy denials return `exit 0` with JSON `permissionDecision: "deny"` (`exit 2` is reserved for malformed or `>256 KB` stdin). By design or conservative matching, the gate denies clean-session edits to `CLAUDE.md`/`AGENTS.md` (`T7`), reads of `*.pem` test fixtures, `.local/`, or `keys.txt` (`T5`), unpinned read-only `mcp__*` calls (`G3`), and tainted-session `git remote`/`git pull` or shell commands whose arguments contain network/encoding keywords (`base64`, `requests`, `socket`, `urllib`, `httpx`). Simple Bash/sh `git commit -m "literal text"` and `--message` forms omit only the literal message from that network scan. Expansions, escapes, extra flags, command chains and other shells retain conservative matching. Credential and control-plane checks still inspect the full original command.
3. **Stock Claude Code MCP Metadata:** Stock `PreToolUse` stdin provides `tool_name` and `tool_input`, not the live `tools/list` schema returned by an MCP server at session startup. Without a companion startup schema verifier or MCP proxy passing `mcp_tool_definition` / `mcp_tool_hash`, runtime `G3` checks enforce server/tool allowlist membership rather than live description drift.
4. **Host Config Protection:** If `.claude/settings.json` and the `gate_state.sqlite3` directory are writable by the same OS user running unconstrained shell tools, a local script executed indirectly by a build tool could modify them unless protected by OS file permissions (`managed-settings.json` / root-owned state or NTFS/POSIX ACLs).

---

## License

MIT License. Copyright (c) 2026 Jonathan Simone / Simone Systems Research LLC. See [LICENSE](LICENSE).
