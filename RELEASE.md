# Delivery instructions and v0.1.2 documentation erratum

This manifest defines fixed delivery targets and verification requirements for the unchanged v0.1.2 runtime and its later documentation correction. Links depend on the publisher completing the corresponding delivery and checks. Their presence does not assert live availability or authorize a public operation.

## Fixed delivery targets

- [Exact runtime source](https://github.com/thisisntjon/claude-hook-bench/tree/fd9bb807f23c428938da31600a6bda8e3e520604)
- [v0.1.2 tagged source](https://github.com/thisisntjon/claude-hook-bench/tree/v0.1.2)
- [v0.1.2 release and documentation erratum](https://github.com/thisisntjon/claude-hook-bench/releases/tag/v0.1.2)
- [Exact runtime wheel](https://github.com/thisisntjon/claude-hook-bench/releases/download/v0.1.2/claude_hook_bench-0.1.2-py3-none-any.whl)
- [Hash-pinned wheel requirements](https://github.com/thisisntjon/claude-hook-bench/releases/download/v0.1.2/wheel-requirements.txt)

## Immutable assets

| Required asset | Bytes | SHA-256 |
|---|---:|---|
| `claude_hook_bench-0.1.2-py3-none-any.whl` | 68,605 | `901317127dcc7ee76fbcd6bce178635b4fca195a77def94738f7bf4122d10543` |
| `wheel-requirements.txt` | 110 | `7e8c55699cdb9ee994c3675f87784566a2b85b114c8d36aee3247953763efd12` |

The requirements asset pins `claude-hook-bench==0.1.2` to that wheel hash. Preserve its exact bytes; do not substitute a newly generated file merely because its package requirement appears equivalent. Consumers need both files for the hash-pinned offline command in [README.md](README.md#install-classify-and-inspect).

Runtime source: `fd9bb807f23c428938da31600a6bda8e3e520604`. Preserve the annotated `v0.1.2` tag object `f81e15124abfd2c5b0dc7438fc88ba155902d87f`, which peels to that source. The corrected README and [selected qualification extract](QUALIFICATION.md) belong to a later documentation-only source commit. The release body must identify that final documentation commit with an immutable link and all four document hashes from the reviewed delivery packet. That pin is recorded after the documentation commit exists, rather than embedded into its own source; it is not a new runtime version.

## Embedded README erratum

The v0.1.2 runtime wheel and tag remain unchanged. Wheel `METADATA` embeds the original README. The later source README corrects the workspace flag, host failure model, character limits, reference-profile interpretation, scanner/serialization/CVP wording and evidence qualifications. Use the corrected source quickstart. This documentation correction does not rebuild or retag the runtime, and the wheel must not be described as built from the later documentation commit.

The source history preserves the earlier README and reported results. Historical results and modeled upstream scores are not current measured rankings. The [earlier qualification](QUALIFICATION.md) reports six generated installed-workflow checks and one separate warm median. The [dated capture](QUALIFICATION-2026-12-13.md) adds 166/166 subprocess scenarios, 25 passed unit methods with one optional crypto skip, and a distinct fresh-process startup measurement. Neither transfers PASS to the inherited historical table or qualifies every module; optional signed approvals remain unqualified.

## Publisher prerequisites and verification

1. Review the exact documentation commit, four-document correction and selected extract. Keep runtime source, original annotated tag, wheel and requirements hash unchanged.
2. Use one explicitly authorized destination operation. Creation at `thisisntjon/claude-hook-bench` must refuse an existing repository. Publishing to an existing destination instead requires verified access and the intended base. Never overwrite unrelated history or replace the runtime tag/assets in place.
3. Obtain explicit approval for the exact source/tag push and release/asset publication. No package-registry upload, website edit, submission or external outreach is included automatically.
4. Publish the final documentation commit's immutable source link and four document hashes in the release body, together with the embedded-README erratum. No follow-up public-source edit is required to supply those identifiers.
5. After delivery, require successful HTTP responses for every fixed target above and the final documentation link, verify that the tag still resolves to the exact runtime, and compare both served download hashes with the manifest. Retain a delivery receipt before reporting availability. Do not silently substitute a different artifact if a check fails.

Do not publish raw qualification logs, local workspace paths, private host/research files or review packets. The reviewed public extract intentionally supplies selected observations and record hashes rather than the private raw records. No new install, timing or broad test campaign is implied by these delivery instructions.
