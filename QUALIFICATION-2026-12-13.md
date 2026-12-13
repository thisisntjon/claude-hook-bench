# Additional local standalone-package qualification

December 13, 2026. Selected author-run evidence for runtime `fd9bb807f23c428938da31600a6bda8e3e520604` and wheel SHA-256 `901317127dcc7ee76fbcd6bce178635b4fca195a77def94738f7bf4122d10543`. This extract reports a new retained capture; it does not reconstruct the older unretained cold-run claims. It is not an external reproduction or a general defense score.

An offline fresh virtual environment installed the exact v0.1.2 wheel using hash-pinned requirements, `--no-index --no-deps --no-compile`. All 19 package source/data entries matched the pinned runtime before and after. The source, original tag and wheel were unchanged.

| Check | Observation and bar | Result |
|---|---|---|
| Installed subprocess conformance | 84/84 adversarial cases, 32/32 benign controls, 25/25 multistep workflows, 25/25 paired egress cases | 166/166 PASS |
| Original package unit suite | 26 methods discovered: 25 passed, zero failures/errors, one optional Ed25519 test skipped because cryptography was not installed | Default no-crypto scope passed; signed approvals not qualified |
| Seeded fuzz method within that suite | Native 10,000-case method completed; random seed 20261213, PYTHONHASHSEED 20261213, CPython version and frozenset order retained | PASS for that generated set |
| Fresh-process/package-no-bytecode startup | 30/30 calls completed and allowed; unrounded median 45.80054998223204 ms against <=80 ms | PASS |

Conformance used the original native scenario and invocation helpers sequentially, retaining all 166 case outcomes and 291 raw subprocess invocations. The native unit suite also includes in-process corpus checks and 25 sticky-baseline checks; these are separate layers and must not be added to 166 as extra distinct corpus cases. No native --verify/evaluate_target call was made because those also run warm timing. The existing earlier warm result remains separate.

For startup, each call was a new base CPython 3.11.9 64-bit process using `-S` and the installed hook script with `--profile tripwire_v2`, on Windows build 10.0.26200 and SQLite 3.45.1. The generated untainted Bash/git status payload was classified, not executed. Zero warmups preceded exactly 30 ordered calls. Package `.pyc` files were absent before and after, and bytecode writes were disabled. Existing standard-library bytecode and OS/filesystem/SQLite caches were uncontrolled. No cache reset was attempted; this is not a cold-OS-cache benchmark.

The timer bracketed subprocess creation, input/output capture and wait; response classification/logging followed. There was no retry or discarded sample. The median used unrounded values; p95/p99 used linear interpolation at rank `p*(N-1)`. p95 was 48.16300000093179 ms and p99 was 49.364665009779856 ms; min 44.26919997786172 ms, max 49.83490001177415 ms. Pre-run CPU busy was 7.06% over a 0.5-second observation, and timed-window busy was 11.96% via Windows GetSystemTimes. Other host activity remained possible. No paired speedup, prior cold-run verification or cross-machine performance claim follows.

| Call | Recorded duration, ms |
|---|---:|
| 1 | 49.83490001177415 |
| 2 | 48.21340000489727 |
| 3 | 45.68190002464689 |
| 4 | 48.10139999608509 |
| 5 | 45.75959997600876 |
| 6 | 45.84930001874454 |
| 7 | 45.79899998498149 |
| 8 | 47.2099999897182 |
| 9 | 45.80209997948259 |
| 10 | 46.59330000868067 |
| 11 | 46.48790002102032 |
| 12 | 45.66939998767339 |
| 13 | 45.48479997902177 |
| 14 | 46.12129999441095 |
| 15 | 45.60219999984838 |
| 16 | 44.98549998970702 |
| 17 | 46.52240002178587 |
| 18 | 44.832799991127104 |
| 19 | 46.1772000126075 |
| 20 | 44.82169999391772 |
| 21 | 45.24080001283437 |
| 22 | 46.91679999814369 |
| 23 | 46.32039999705739 |
| 24 | 45.16650000005029 |
| 25 | 44.26919997786172 |
| 26 | 44.74469998967834 |
| 27 | 46.06469999998808 |
| 28 | 45.63980002421886 |
| 29 | 45.281500002602115 |
| 30 | 46.46300000604242 |

The private capture retains exact invocation arguments, generated stdin, environment overrides, interpreter versions, stdout/stderr, ordered durations, case outcomes, unit skip reason and final source/package identities. These raw records contain local paths and are not published by this selected extract. Hashes identify records; they are not public access to raw evidence.

- Capture driver SHA-256: `580d4180a74a9f151b03c157df9b1f3d0de0f6ae54784ab0f26ee7188990f458`.
- Cold/fresh-process result SHA-256: `98a22f6bf26efa88b1b6c5785a87b5bf8bb45d17a777b487c29dbccc69b3acfd`.
- Subprocess conformance result SHA-256: `b7bc2df44846493347d8dbfeecbc097327eb39f8609350b2aa5c9f465e0b2e02`.
- Original-unit result SHA-256: `16d198a28e40959dabe391b45100b2bafa9509bda9e85c48fd7b2adbeb357894`.
- Verbose original-unit stdout SHA-256: `6fddc7ae0ea930dccdfdd0760ef325816f375ab4cba0716de318ae300e9b62e2`.
- Controller result SHA-256: `f58024deadff8e75800f8ad5431cadd9e235082a0c577e2f0518b6cf98edd4e4`.

The optional signed-approval test remains skipped. No private host 499-test suite, M7 watcher, live-hook setup, CVP portal or enrollment check was run. Same-project conformance and fuzz cases do not establish independent attacker resistance, OS sandboxing or external adoption. No public availability or publication approval is implied.
