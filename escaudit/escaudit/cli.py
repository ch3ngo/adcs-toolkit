"""Command line: collect, analyze, diff."""

from __future__ import annotations

import argparse
import json
import sys

from . import SCHEMA_VERSION, __version__
from .analyze import analyze
from .diff import diff_reports
from .model import Document
from .report import render_diff, render_table, write_json
from .rules.base import SEVERITIES


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="escaudit",
        description="Full-surface AD CS auditor: LDAP objects, CA registry state, ESC1-ESC17 and H1-H13.",
    )
    parser.add_argument("--version", action="version", version=f"escaudit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    collect = sub.add_parser("collect", help="collect LDAP and CA-side state into a JSON document")
    collect.add_argument("--dc-ip", required=True, help="domain controller IP or hostname")
    collect.add_argument("-u", "--username", required=True, help="user@domain or DOMAIN\\user")
    collect.add_argument("-p", "--password", default=None)
    collect.add_argument("-k", "--kerberos", action="store_true", help="use the Kerberos ticket cache instead of a password")
    collect.add_argument("--ca-host", default=None, help="CA host for the remote registry half")
    collect.add_argument("--certutil-dump", default=None, help="saved certutil -getreg text when RPC is unavailable")
    collect.add_argument("--json", required=True, help="output document path")
    collect.add_argument("--principal", action="append", default=[], help="extra principal to evaluate as low privileged")
    collect.add_argument("--domain", default=None, help="domain to bind to when the UPN does not carry it")
    collect.add_argument("--no-registry", action="store_true", help="skip the CA-side collection entirely")

    analyse = sub.add_parser("analyze", help="run the rule engine over a collected document")
    analyse.add_argument("document")
    analyse.add_argument("--table", action="store_true", help="print the human table")
    analyse.add_argument("--json", dest="json_out", default=None, help="write the analysis JSON here")
    analyse.add_argument("--principal", action="append", default=[], help="extra principal to evaluate as low privileged")
    analyse.add_argument(
        "--no-inferred-principals",
        dest="no_inferred_principals",
        action="store_true",
        help=(
            "do not evaluate concrete non-tier-0 ACE trustees; use only the "
            "document's low_priv_principals and --principal"
        ),
    )
    analyse.add_argument(
        "--fail-on",
        choices=("none",) + SEVERITIES,
        default="none",
        help="exit 2 when a finding at or above this severity exists",
    )

    diff = sub.add_parser("diff", help="compare two analysis JSON files")
    diff.add_argument("baseline")
    diff.add_argument("current")
    diff.add_argument("--json", dest="json_out", default=None)
    diff.add_argument("--table", action="store_true")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "collect":
        return _collect(args)
    if args.command == "analyze":
        return _analyze(args)
    if args.command == "diff":
        return _diff(args)
    return 0


def _collect(args: argparse.Namespace) -> int:
    from .collect import build_document

    document = build_document(
        dc_ip=args.dc_ip,
        username=args.username,
        password=args.password,
        kerberos=args.kerberos,
        domain=args.domain,
        ca_host=args.ca_host,
        certutil_dump=args.certutil_dump,
        principals=args.principal,
        collect_registry=not args.no_registry,
    )
    write_json(document, args.json)
    collection = document.get("collection", {})
    print(f"wrote {args.json} (schema {document.get('schema_version', SCHEMA_VERSION)})")
    for name, state in collection.items():
        if isinstance(state, dict):
            print(f"  {name}: {state.get('status', 'unknown')}")
    return 0


def _analyze(args: argparse.Namespace) -> int:
    document = Document.load(args.document)
    if args.no_inferred_principals:
        document.set_low_priv_inference(False)
    if args.principal:
        document.principal_overrides.extend(args.principal)
        document.set_low_priv_inference(document.low_priv_inferred)
    report = analyze(document, source=args.document)
    if args.json_out:
        write_json(report, args.json_out)
    if args.table or not args.json_out:
        print(render_table(report))
    if args.fail_on != "none":
        order = {name: index for index, name in enumerate(SEVERITIES)}
        threshold = order[args.fail_on]
        if any(order.get(f["severity"], 99) <= threshold for f in report["findings"]):
            return 2
    return 0


def _diff(args: argparse.Namespace) -> int:
    with open(args.baseline, "r", encoding="utf-8") as handle:
        baseline = json.load(handle)
    with open(args.current, "r", encoding="utf-8") as handle:
        current = json.load(handle)
    result = diff_reports(baseline, current)
    if args.json_out:
        write_json(result, args.json_out)
    if args.table or not args.json_out:
        print(render_diff(result))
    return 1 if (result["summary"]["added"] or result["summary"]["changed"]) else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
