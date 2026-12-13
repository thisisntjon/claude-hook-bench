# Delivery instructions and v0.1.2 documentation erratum

This is a proposed delivery manifest, not a released download page. Public destination/access and publication approval remain unresolved. No URL below promises an available package, and no public operation is authorized by this file.

## Immutable assets

| Required asset | Bytes | SHA-256 |
|---|---:|---|
| `claude_hook_bench-0.1.2-py3-none-any.whl` | 68,605 | `901317127dcc7ee76fbcd6bce178635b4fca195a77def94738f7bf4122d10543` |
| `wheel-requirements.txt` | 110 | `7e8c55699cdb9ee994c3675f87784566a2b85b114c8d36aee3247953763efd12` |

The requirements asset pins `claude-hook-bench==0.1.2` to that wheel hash. Preserve its exact bytes; do not substitute a newly generated file merely because its package requirement appears equivalent. Consumers need both files for the hash-pinned offline command in [README.md](README.md#install-classify-and-inspect).

Runtime source: `fd9bb807f23c428938da31600a6bda8e3e520604`. Preserve the annotated `v0.1.2` tag object `f81e15124abfd2c5b0dc7438fc88ba155902d87f`, which peels to that source. The corrected README and [selected qualification extract](QUALIFICATION.md) belong to a later documentation-only source commit. Its immutable pin and exact documentation hashes must be captured in the separately reviewed delivery packet before publication; they are not a new runtime version.

## Embedded README erratum

The v0.1.2 runtime wheel and tag remain unchanged. Wheel `METADATA` embeds the original README. The later source README corrects the workspace flag, host failure model, character limits, reference-profile interpretation, scanner/serialization/CVP wording and evidence qualifications. Use the corrected source quickstart. This documentation correction does not rebuild or retag the runtime, and the wheel must not be described as built from the later documentation commit.

The source history preserves the earlier README and reported results. Historical results and modeled upstream scores are not current measured rankings. The selected qualification reports six generated installed-workflow checks and one separately measured warm median; it does not qualify the full inherited suite or every module.

## Publication preconditions

1. Obtain a separate review of the exact documentation commit, three-file diff and selected extract. Keep runtime source, original tag, wheel and requirements hash unchanged.
2. Establish one authorized destination operation. The proposed name is `thisisntjon/claude-hook-bench`; availability/access has not been established. Creating it requires explicit approval and must refuse an already existing repository. An existing destination instead needs verified access and the intended base before any push. Do not assume either outcome, overwrite history or retry a stopped access route without changed conditions.
3. Obtain explicit approval for the exact source push and any release/asset publication. No package-registry upload, website edit, submission or external outreach is included automatically.
4. After an authorized successful delivery, add working immutable source/tag links and exact wheel/requirements download links to the delivery record, verify their served hashes, and label the later documentation correction. Until then, all such release links are contingent and omitted.

Do not publish raw qualification logs, local workspace paths, private host/research files or review packets. The reviewed public extract intentionally supplies selected observations and record hashes rather than the private raw records. No new install, timing or broad test campaign is implied by these delivery instructions.
