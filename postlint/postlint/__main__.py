"""Command line entry point for postlint."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import Finding, lint, load_post, totals
from .report import render

ADCS_DIR = Path(__file__).resolve().parents[3]
DEFAULT_SITE_ROOT = Path(".")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="postlint",
        description="Publish-readiness linter for the AD CS blog series.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="post files (default: every 2026-*.md in the adcs directory)",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=ADCS_DIR / "POSTLINT-REPORT.md",
        help="markdown report to write",
    )
    parser.add_argument(
        "--site-root",
        type=Path,
        default=DEFAULT_SITE_ROOT,
        help="Jekyll site root for site-absolute links (default: current directory)",
    )
    parser.add_argument("--json", type=Path, help="optional JSON findings dump")
    parser.add_argument(
        "--fail-on",
        choices=("error", "warning"),
        help="exit non-zero when findings at this level exist",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.paths:
        paths = sorted(p.resolve() for p in args.paths)
    else:
        paths = sorted((ADCS_DIR).glob("2026-*.md"))
    if not paths:
        print("postlint: no posts found", file=sys.stderr)
        return 2

    posts = [load_post(path) for path in paths]
    findings, inventory = lint(posts, args.site_root)
    summary = totals(posts, findings)

    report = render(
        posts,
        findings,
        inventory,
        args.report,
        corpus=paths[0].parent,
        site_root=args.site_root,
    )
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(report, encoding="utf-8")

    if args.json:
        payload = {
            "totals": summary,
            "findings": [f.__dict__ for f in findings],
        }
        args.json.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print(
        f"postlint: {summary['posts']} posts, {summary['words']:,} words, "
        f"{summary['errors']} errors, {summary['warnings']} warnings, "
        f"{summary['info']} info"
    )
    print(f"report: {args.report}")

    if args.fail_on == "error" and summary["errors"]:
        return 1
    if args.fail_on == "warning" and (summary["errors"] or summary["warnings"]):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
