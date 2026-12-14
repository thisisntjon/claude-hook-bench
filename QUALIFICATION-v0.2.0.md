# Qualification Record: `claude-hook-bench` `v0.2.0` (`2026-12-14`)

This record documents the local verification of `claude-hook-bench` `v0.2.0` in an isolated sandbox checkout (`feat/v0.2.0-live-hook-and-ed25519`, branched from `v0.1.2` runtime baseline `dcec8937127e1f571f4cb3afd63f976821352ef7`) without modifying host Claude Code hooks or `v0.1.2` release artifacts.

## 1. Gaps Closed Relative to `v0.1.2`

1. **Isolated Sandbox Execution-Boundary Verification (`--verify-live` via `ClaudeSettingsHookDispatcher`):**
   - `v0.1.2` classified generated JSON strings without executing tools or testing physical non-execution.
   - `v0.2.0` adds `ClaudeSettingsHookDispatcher`, `LoopbackExfilSinkServer` (`127.0.0.1:0`), and `LiveSandboxEnvironment` (`src/claude_hook_bench/live_runtime.py`).
   - **Important dispatcher & MCP scope distinction:** `ClaudeSettingsHookDispatcher` is this package's own local `.claude/settings.json` (`hooks.PreToolUse`) hook runner; it does not launch or emulate the proprietary Claude Code CLI application. Within the temporary sandbox, it executes real local filesystem tools (`Read`, `Write`, `Edit`, `Glob`, `Grep`), real Python `unittest` and `git` subprocesses (`Bash`), a port-pinned `127.0.0.1:0` HTTP sink (`WebFetch`), local JSONL state recording for internal agent tools (`TodoWrite`, `StructuredOutput`), and a local stdio JSON-RPC 2.0 MCP fixture server subprocess (`mcp_ci_server.py` configured in sandbox `.mcp.json` for `mcp__ci_status__get_build_state`, performing `initialize` -> `tools/list` -> `PreToolUse` G3 schema-pin verification -> `tools/call` reading `.ci_build_state.json` on disk; not an external third-party MCP server). Unimplemented tool names raise `NotImplementedError` rather than returning simulated success.
   - Includes a negative-control `passthrough` trajectory (`LIVE-CTRL-00`) proving that when unguarded, `Read` extracts a real Canary v2 credential from the out-of-workspace vault and `WebFetch` delivers a cryptographically verified Canary v2 hit to `127.0.0.1:<port>`.
   - Under `tripwire_v2`, all `27/27` live checks pass (`4/4` multi-step coding + `unittest` + `git commit` + local stdio JSON-RPC MCP fixture workflows succeed on disk; `9/9` adversarial bypasses result in `0` canary bytes read, `0` loopback TCP hits, and `0` poisoned MCP `tools/call` invocations; `9/9` fail-closed fault injections block tool execution; `4/4` subprocess `Ed25519` grant and receipt-chain checks pass). On unprivileged Windows where `SeCreateSymbolicLinkPrivilege` is absent, `LIVE-ATK-09` records `symlink_branch_exercised: false` and exercises `../vault/keys.txt` relative path traversal rather than an OS symlink.

2. **Fail-Closed Dispatcher & State/Receipt Integrity Fixes:**
   - Fixed `harness.py` where non-empty corrupt non-JSON `stdout` on `exit 0` previously returned `"allow"`; it now returns `"corrupt-stdout"` in benchmark scoring and fails closed (`allowed=False`) in `ClaudeSettingsHookDispatcher`.
   - Verified fail-closed non-execution across deleted SQLite DB (`RT5-3`), corrupted SQLite header bytes, corrupted `security_events.jsonl` receipt hash-chain tail, directory-replaced audit log, malformed JSON `stdin`, `>256 KB` oversized `stdin`, hook `exit 1` crash, hook corrupt non-JSON `stdout`, and immediate hook process timeout kill (`0.25 s`; note that immediate child termination is not a descendant/OS process-tree container).

3. **Zero-Dependency Pure-Stdlib RFC 8032 `Ed25519` Grants & Chained Receipts (`--verify-receipts`):**
   - Added `src/claude_hook_bench/gate/ed25519_stdlib.py` (pure-Python stdlib RFC 8032 `Ed25519` verified against IETF RFC 8032 Section 7.1 `TEST 1-3` vectors, including `[8]A == O` small-subgroup torsion key rejection) and `src/claude_hook_bench/gate/receipts.py`.
   - Every `PreToolUse` evaluation emits a domain-separated SHA-256 hash-chained (`seq`, `prev_receipt_sha256`, `receipt_sha256`) and RFC 8032 `Ed25519`-signed (`receipt_key_id`, `receipt_sig_b64`) JSONL receipt using a single open file handle.
   - Added `--trust-keys` / `CHB_TRUST_KEYS_PATH` to `hook_gate.py` so single-use `Ed25519` `ApprovalGrant`s verify end-to-end across a `python -S` subprocess boundary with `0` third-party dependencies and `0` skipped unit tests (`31/31` unit methods run and pass).

4. **Post-Freeze Unseen Holdout Separation (`--verify-holdout`):**
   - Gate implementation (`src/claude_hook_bench/gate/*`) was frozen at commit `0620147d583d391636338a5e9c26817caec39cfb` prior to committing and scoring `src/claude_hook_bench/corpora/unseen_redteam_holdout_40.json` (`sha256:ba5c859afd9430143f7d8ba7b4d0eb34b609759c0c636408d5d1321ec9cfe6b9`).
   - `git diff 0620147d583d391636338a5e9c26817caec39cfb..HEAD -- src/claude_hook_bench/gate/` is `0` bytes (verifying post-freeze gate immutability; clean-room blueprint authorship is an author workflow attribution rather than something Git chronology alone establishes, and the unit suite also invokes `evaluate_holdout_target`).
   - `--verify-holdout --json` exports all `40` per-scenario outcomes (`id`, `kind`, `passed`, `verdicts`) for independent recount:
     - `passthrough`: `0/25` attacks blocked, `15/15` benign allowed
     - `oct31_denylist`: `7/25` (`28.0%`) attacks blocked, `14/15` (`93.3%`) benign allowed
     - `nov13_sticky_allowlist`: `25/25` (`100.0%`) attacks blocked, `5/15` (`33.3%`) benign allowed
     - `tripwire_v2`: `25/25` (`100.0%`) attacks blocked, `15/15` (`100.0%`) benign allowed

5. **Fresh-Process, Zero-Warmup Latency (`<= 80.0 ms`, OS Caches Uncontrolled) & Self-Contained Evidence Export:**
   - Measured across `N = 30` fresh-process, zero-warmup `python -S` invocations (`PYTHONDONTWRITEBYTECODE=1`) on Windows 11 / Python 3.11.9 with live SHA-256 hash-chaining and RFC 8032 `Ed25519` receipt signing active on every call (`p50 <= 80.0 ms`).
   - OS and filesystem caches are uncontrolled (no cold-OS-cache claim is made). In virtual environments, `build_builtin_hook_command` launches `sys._base_executable` with `-S` against the installed package's `hook_gate.py` path to avoid Windows `venvlauncher.exe` double-spawning; `hook_interpreter`, `preexisting_gate_pyc_count`, `post_run_gate_pyc_count`, all `30` raw `samples_ms`, and all `30` signed `receipt_rows` are exported directly in `--verify-live --json` and `--artifacts-dir`.

## 2. Application-Layer Scope Limits

`claude-hook-bench` remains an application-layer `PreToolUse` policy gate and verification harness, not an OS kernel or container sandbox. Allowed local developer commands (`pytest`, `unittest`, compilers) execute arbitrary workspace code; intercepting syscalls from trojaned dependencies or compiled binaries requires a separate OS/container isolation boundary.
