"""oidlink command line."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .analyze import SEVERITIES, analyze
from .collect import collect_live, load_certlog
from .report import render_json, render_table


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oidlink",
        description="ESC13 amplification checker: issuance policy OIDs, msDS-OIDToGroupLink objects, template enrollability (T11 / H18).",
    )
    parser.add_argument("--version", action="version", version=f"oidlink {__version__}")

    parser.add_argument("--dc-ip", default=None, help="domain controller IP or hostname")
    parser.add_argument("-u", "--username", default=None, help="user@domain or DOMAIN\\user")
    parser.add_argument("-p", "--password", default=None)
    parser.add_argument("--ca-name", default=None, help="CA common name; omit to use the first pKIEnrollmentService object")
    parser.add_argument("--ldap-json", default=None, help="offline LDAP result (JSON document); no network")
    parser.add_argument("--certlog", default=None, help="JSONL of issued requests with a cert.policies list")
    parser.add_argument(
        "--principal",
        action="append",
        default=[],
        help="extra principal to evaluate as low privileged (a name or a SID)",
    )

    parser.add_argument("--json", action="store_true", help="print the result as JSON instead of the table")
    parser.add_argument("--json-out", default=None, help="also write the JSON result to this path")
    parser.add_argument(
        "--fail-on",
        choices=("none",) + tuple(name.lower() for name in SEVERITIES),
        default="none",
        help="exit 2 when a finding at or above this severity exists",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.ldap_json:
        if not args.dc_ip or not args.username:
            parser.error("--dc-ip and -u are required unless --ldap-json is used")

    try:
        if args.ldap_json:
            document = json.loads(Path(args.ldap_json).read_text(encoding="utf-8"))
        else:
            document = collect_live(args.dc_ip, args.username, args.password, args.ca_name)
        certlog = load_certlog(args.certlog) if args.certlog else None
        report = analyze(document, extra_principals=args.principal, certlog=certlog)
    except Exception as exc:
        print(f"oidlink: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(render_json(report))
    else:
        print(render_table(report))

    if args.json_out:
        Path(args.json_out).write_text(render_json(report) + "\n", encoding="utf-8")

    if args.fail_on != "none" and _meets_threshold(report, args.fail_on.upper()):
        return 2
    return 0


def _meets_threshold(report: dict, threshold: str) -> bool:
    rank = {name: index for index, name in enumerate(SEVERITIES)}
    minimum = rank.get(threshold)
    if minimum is None:
        return False
    return any(rank.get(finding.get("severity"), -1) >= minimum for finding in report.get("findings") or [])


__all__ = ["build_parser", "main"]
