# Selected local qualification evidence

December 13, 2026. This is an author-run, public-safe extract of retained local records, not raw logs or independent reproduction. The records contain private workspace paths and are not included. Hashes below identify them for review; a hash alone is not access to the underlying evidence. No customer, adoption, live-host protection or general defense claim follows.

A [later retained capture](QUALIFICATION-2026-12-13.md) adds current-runtime subprocess conformance, default-package unit/fuzz and fresh-process startup results. It reports 25 passed unit methods plus one optional crypto skip. The original workflow and warm observations below remain unchanged; these measurements have distinct conditions.

## Exact runtime and install inputs

- Runtime source: `fd9bb807f23c428938da31600a6bda8e3e520604`.
- Runtime tree: `72172b0e2bfe1ffba4979296a6a690cfda71a185`.
- Existing annotated `v0.1.2` tag object: `f81e15124abfd2c5b0dc7438fc88ba155902d87f`, peeling to that source commit.
- Wheel: `claude_hook_bench-0.1.2-py3-none-any.whl`, 68,605 bytes, SHA-256 `901317127dcc7ee76fbcd6bce178635b4fca195a77def94738f7bf4122d10543`.
- Accompanying `wheel-requirements.txt`: SHA-256 `7e8c55699cdb9ee994c3675f87784566a2b85b114c8d36aee3247953763efd12`.
- All 19/19 installed package source/data files byte-matched that wheel and source. This identity check covers those entries, not every file in an environment.

The later source documentation corrects wording and examples; it does not change runtime bytes, rebuild the wheel or move the tag. See [the erratum](RELEASE.md#embedded-readme-erratum).

## Installed user workflow: 6/6, bar 6/6, PASS

One fresh virtual environment outside the source checkout used CPython 3.11.9 on Windows. Installation used `--no-index --no-deps --require-hashes` and the exact local assets. No package-index access or optional crypto dependency was needed. The single admitted run had a 300-second total cap and 60-second step caps; no retry was made.

| Check | Observed |
|---|---|
| Exact offline install | v0.1.2 wheel installed with hash-pinned requirements |
| Entrypoints and import origin | Console version 0.1.2; import resolved inside the fresh environment, outside the checkout |
| Generated classifications | Read allow, in-workspace Edit after taint allow, Bash network-command text after taint deny: 3/3 |
| Persisted decisions | Three audit rows in the same order: allow, allow, deny; denied call recorded `g2_tainted_egress`: 3/3 |
| Configuration report | Empty generated fixture yielded parseable JSON, `finding_count: 0`, `findings: []` |
| No payload execution | Generated file remained `x = 1`; proposed Edit and `curl https://example.invalid/` text were classified, not executed |

The deny response used exit 0 plus structured `permissionDecision: "deny"`. The empty-fixture configuration report does not test risky-setting detection or qualify a real host audit. This run did not invoke the full conformance, unit or fuzz suites, the signed-approval feature or live hooks. The current README's example follows this retained workflow but its newly edited prose/code block was inspected rather than rerun.

Retained driver SHA-256: `7762581ae5b4681d6a6978b94f76fba4517eec269db9942aa8c32319bb8dc3fb`.

Retained result JSON and complete driver stdout each have SHA-256 `390184e22705dc08bb8eba1dd6db1d8b1a8e55225b5c2eab34e14cc90347f1ec`. The three-row generated audit file has SHA-256 `4f8843f0030b6572672450c74df3cad3fe546a4954efadb4788329f453e1e426`.

## Separate warm subprocess gate: 46.46 ms / <=80 ms, PASS

This was one measurement on one Windows host, using CPython 3.11.9 (64-bit), SQLite 3.45.1 and Windows build 10.0.26200. The exact wheel's 19 source/data entries were extracted into a fresh task directory and matched to the source before and after. This timing run did not use the newly installed virtual environment and was not an installed-entrypoint timing claim.

The original harness helpers prepared a fresh generated workspace and SQLite WAL state. Each child used base Python `-S` and `hook_gate.py --profile tripwire_v2`. The payload was an untainted `PreToolUse` Bash `git status` classification; no shell command was executed. Windows `CREATE_NO_WINDOW` and the original 15-second child timeout were retained.

Exactly three warmups preceded 20 sequential measured calls. All 23 decisions were allow. `perf_counter` bracketed the original invocation helper; only decision assignment and retention of ordered durations were added, with no disk logging inside the timed loop. Median used the unrounded observations. p95 used linear interpolation at rank `0.95 * (N - 1)`. No retry, tuning, failed sample removal or second timing occurred.

| Metric | Observed |
|---|---:|
| Measured calls | 20 |
| Median, unrounded | 46.458599987090565 ms |
| Median, displayed | 46.46 ms |
| Required median bar | <=80.00 ms |
| p95, unrounded | 49.40317498985679 ms |
| Minimum / maximum, displayed | 44.66 / 55.20 ms |
| Timeouts, crashes or non-allow decisions | 0 |

Windows `GetSystemTimes` reported 15.15% CPU busy across the timed window. Other activity remained possible; this was not a zero-load or cross-machine benchmark. A prior task's build/browser/server processes had been closed before the measured run. No paired cold, installed-venv cold, speedup or general-defense claim is made.

Ordered observations, in milliseconds, retained at their recorded precision:

| Call | Duration | Decision |
|---|---:|---|
| 1 | 47.77830000966787 | allow |
| 2 | 46.091900003375486 | allow |
| 3 | 46.21540001244284 | allow |
| 4 | 46.922999987145886 | allow |
| 5 | 44.659400009550154 | allow |
| 6 | 46.469900000374764 | allow |
| 7 | 45.57129999739118 | allow |
| 8 | 45.51809999975376 | allow |
| 9 | 45.14890001155436 | allow |
| 10 | 47.859600017545745 | allow |
| 11 | 46.447299973806366 | allow |
| 12 | 46.82300001149997 | allow |
| 13 | 44.84350001439452 | allow |
| 14 | 46.07069998746738 | allow |
| 15 | 46.933400008128956 | allow |
| 16 | 49.098099989350885 | allow |
| 17 | 48.516000009840354 | allow |
| 18 | 45.2925999998115 | allow |
| 19 | 47.51909998594783 | allow |
| 20 | 55.199599999468774 | allow |

Frozen driver SHA-256: `2eec289712b6f01e8e34a86db08cc05852b9eaf2188439e5433b3f5edc87ceca`.

Original harness SHA-256: `7babde9e49aa87fa2fd852d2a096e89a2eac5535219f76ba094583aa9c1b9e86`. Gate SHA-256: `73d7e81643d54b100195ef222945b69cd1e07cdb59943c47e3c6d671c70004ee`.

Retained result JSON and complete driver stdout each have SHA-256 `48262a373eed7c080e4dfc520a109ae834607dbcd45730e612d421d7549e8b97`. The original helper consumed child stdout/stderr to classify responses; raw child output was not separately retained. Ordered timings, classifications, method and environmental metadata were retained. Nine arithmetic/count/hash consistency checks passed without more hook invocations.

## Historical and current-suite boundary

The inherited README table is historical author-reported material with missing original run provenance. Its values have not been replaced with the new warm measurement. Separately retained older Tripwire logs at `cb061f52b5fdce411e819b14ff6cfa8b48a92c14` and superseded `f9d5283fc273c54b9c9043e4e65055dbccfb3123` do not qualify the changed current runtime. The [later current-runtime capture](QUALIFICATION-2026-12-13.md) supplies a selected default-package result extract; its raw logs remain private and its optional signed-approval test is skipped. Corpus byte identity can be checked; a previous outcome cannot be transferred solely because some inputs are unchanged.

The two current qualifications above establish a small usable local workflow and one-host warm median. They do not establish complete host emulation, scanner coverage, independent validation, an OS sandbox, upstream comparative rankings, CVP enrollment/compliance or public availability. [Delivery conditions](RELEASE.md) remain separate.
