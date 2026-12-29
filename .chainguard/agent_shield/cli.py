"""Command-line entrypoint for agent-shield (zero external dependencies)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

# Ensure direct execution via `python3 .chainguard/agent_shield/cli.py` works cleanly.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent_shield.diff_utils import (  # noqa: E402
    discover_all_targets,
    discover_diff_targets,
    read_text_safely,
)
from agent_shield.reporter import format_json, format_sarif, format_text  # noqa: E402
from agent_shield.rules import Finding, scan_file  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="agent-shield",
        description="Zero-network prompt-injection and invisible Unicode firewall for PRs.",
    )
    parser.add_argument(
        "--repo",
        default=".",
        help="Path to the repository root to scan (default: current directory).",
    )
    parser.add_argument(
        "--base",
        default=None,
        help="Explicit git base commit/ref for PR diff mode (overrides CHAINGUARD_BASE_REVISION).",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Scan all repository text files instead of only git PR diff additions.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format (default: text).",
    )
    return parser


def run_scan(repo_root: Path, base_ref: Optional[str], scan_all: bool) -> tuple[List[Finding], str, int]:
    """Run the scan and return (findings, mode_label, files_scanned)."""
    if scan_all:
        targets = discover_all_targets(repo_root)
        mode = "full-repo"
    else:
        targets, mode = discover_diff_targets(repo_root, base_ref)

    all_findings: List[Finding] = []
    scanned_count = 0

    for target in targets:
        full_path = repo_root / target.rel_path
        if not full_path.is_file():
            continue
        lines = read_text_safely(full_path)
        if lines is None:
            continue
        scanned_count += 1
        all_findings.extend(scan_file(target.rel_path, lines, target.added_lines))

    return all_findings, mode, scanned_count


def main(argv: Optional[List[str]] = None) -> int:
    """CLI main entry point returning 0 on clean pass and 1 when threats are found."""
    args = build_parser().parse_args(argv)
    repo_root = Path(args.repo).resolve()
    if not repo_root.is_dir():
        print(f"agent-shield error: repository path not found: {repo_root}", file=sys.stderr)
        return 2

    findings, mode, files_scanned = run_scan(repo_root, args.base, args.all)

    if args.format == "json":
        output = format_json(findings, mode, files_scanned)
    elif args.format == "sarif":
        output = format_sarif(findings)
    else:
        output = format_text(findings, mode, files_scanned)

    print(output)
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
