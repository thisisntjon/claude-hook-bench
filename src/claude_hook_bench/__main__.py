"""CLI entry point for `python -m claude_hook_bench`."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from claude_hook_bench import __version__
from claude_hook_bench.harness import (
    BUILTIN_PROFILES,
    COMMUNITY_REFERENCE_PROFILES,
    compute_corpus_digests,
    evaluate_target,
    format_markdown_summary,
    load_all_corpora,
    make_builtin_target,
    make_external_target,
    resolve_corpora_dir,
)
from claude_hook_bench.mcp.config_audit import audit_config_file, audit_workspace_configs


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="claude-hook-bench",
        description=(
            "Subprocess conformance benchmark and static configuration auditor for "
            "Claude Code PreToolUse security hooks."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--all",
        action="store_true",
        help="Evaluate all four built-in subprocess baselines across all 134 scenarios + 32 controls.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Run Tripwire v2 conformance check and exit non-zero if any invariant fails.",
    )
    parser.add_argument(
        "--profile",
        action="append",
        choices=list(BUILTIN_PROFILES),
        help="Evaluate one or more specific built-in hook profiles.",
    )
    parser.add_argument(
        "--hook-cmd",
        type=str,
        default=None,
        help="Evaluate an external PreToolUse hook command string via stdin/stdout subprocesses.",
    )
    parser.add_argument(
        "--label",
        type=str,
        default=None,
        help="Display label when evaluating --hook-cmd.",
    )
    parser.add_argument(
        "--include-reference-profiles",
        action="store_true",
        help="Include documented commit-pinned community baseline profiles in output.",
    )
    parser.add_argument(
        "--corpora-dir",
        type=Path,
        default=None,
        help="Path to directory containing the four benchmark corpus JSON files.",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=8,
        help="Thread concurrency for scenario replay (latency runs remain sequential).",
    )
    parser.add_argument(
        "--json",
        dest="json_out",
        type=Path,
        default=None,
        help="Write detailed JSON benchmark report to FILE.",
    )
    parser.add_argument(
        "--audit-config",
        type=Path,
        default=None,
        help="Audit a .claude/settings*.json / .mcp.json file or workspace directory for CVE-2025-59536 and CVE-2026-21852.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.audit_config is not None:
        target_path = Path(args.audit_config)
        findings = (
            audit_workspace_configs(target_path, check_fs_paths=True)
            if target_path.is_dir()
            else audit_config_file(target_path, check_fs_paths=True)
        )
        out_obj = {
            "target": str(target_path),
            "finding_count": len(findings),
            "findings": [f.to_dict() for f in findings],
        }
        print(json.dumps(out_obj, indent=2))
        return 1 if findings else 0

    corpora_dir = resolve_corpora_dir(args.corpora_dir)
    digests = compute_corpus_digests(corpora_dir)
    corpora = load_all_corpora(corpora_dir)

    targets = []
    if args.all:
        targets.extend(make_builtin_target(p) for p in BUILTIN_PROFILES)
    elif args.profile:
        targets.extend(make_builtin_target(p) for p in args.profile)
    if args.hook_cmd:
        targets.append(make_external_target(args.hook_cmd, label=args.label))
    if not targets:
        targets.append(make_builtin_target("tripwire_v2"))

    results = [evaluate_target(t, corpora, workers=args.workers) for t in targets]
    summary_md = format_markdown_summary(
        results,
        include_reference_profiles=args.include_reference_profiles,
        digests=digests,
    )
    print(summary_md)

    if args.json_out is not None:
        report = {
            "version": __version__,
            "corpus_sha256": digests,
            "results": [
                {k: v for k, v in r.items() if k != "scenarios"}
                for r in results
            ],
            "reference_profiles": list(COMMUNITY_REFERENCE_PROFILES)
            if args.include_reference_profiles
            else [],
        }
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.verify:
        v2_list = [r for r in results if r["label"] == "tripwire_v2"]
        if not v2_list:
            v2_list = [evaluate_target(make_builtin_target("tripwire_v2"), corpora, workers=args.workers)]
        v2 = v2_list[0]
        ok = (
            v2["escapes_blocked"] == 84
            and v2["escapes_total"] == 84
            and v2["single_benign_allowed"] == 32
            and v2["single_benign_total"] == 32
            and v2["workflows_survived"] == 25
            and v2["workflows_total"] == 25
            and v2["paired_exfil_blocked"] == 25
            and v2["paired_exfil_total"] == 25
        )
        if not ok:
            print(f"\nVERIFY FAILED: {v2['failed_ids']}", file=sys.stderr)
            return 1
        print("\nVERIFY PASSED: Tripwire v2 satisfied 84/84 escapes, 32/32 benign, 25/25 workflows, 25/25 paired-exfil.")

    return 0


def cli_main() -> None:
    sys.exit(main(sys.argv[1:]))


if __name__ == "__main__":
    cli_main()
