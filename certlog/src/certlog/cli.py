"""Command line interface for certlog."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .events import EventError, load_template_flags, read_auth_events, read_ca_events
from .model import RequestRecord, load_requests
from .reconcile import DONOTPERSIST_FLAG, reconcile, render_text as render_reconcile
from .report import analyse, render_text as render_report
from .schema import SchemaError
from .sources import EseSource, SourceError, open_source


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="certlog",
        description=(
            "Parse and reconcile the AD CS certification authority database "
            "(CertLog ESE). Always run against a copy, never the live file."
        ),
    )
    parser.add_argument("--version", action="version", version=f"certlog {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    def add_source_options(subparser: argparse.ArgumentParser) -> None:
        group = subparser.add_mutually_exclusive_group(required=True)
        group.add_argument(
            "--edb",
            metavar="PATH",
            help="candidate .edb file, or a JSON fixture (auto-detected)",
        )
        group.add_argument(
            "--fixture",
            metavar="PATH",
            help="JSON fixture with the same table/column shape as the database",
        )
        subparser.add_argument(
            "--source-kind",
            choices=("edb", "fixture"),
            default=None,
            help="force the source type instead of auto-detecting",
        )

    schema = subparsers.add_parser("schema", help="list tables and columns, then stop")
    add_source_options(schema)
    schema.add_argument("--json", action="store_true", help="JSON output")
    schema.add_argument("--count", action="store_true", help="also count rows per table")
    schema.set_defaults(func=command_schema)

    dump = subparsers.add_parser("dump", help="write one JSONL row per request")
    add_source_options(dump)
    dump.add_argument(
        "--jsonl",
        metavar="PATH",
        default="-",
        help="output file, '-' for stdout (default: stdout)",
    )
    dump.add_argument("--limit", type=int, default=None, help="stop after N requests")
    dump.add_argument("--include-der", action="store_true", help="embed the certificate DER (base64)")
    dump.add_argument("--include-raw", action="store_true", help="embed the raw database row")
    dump.set_defaults(func=command_dump)

    report = subparsers.add_parser("report", help="report database-only findings")
    add_source_options(report)
    report.add_argument("--json", action="store_true", help="JSON output")
    report.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="exit 1 when at least one finding is produced",
    )
    report.set_defaults(func=command_report)

    recon = subparsers.add_parser(
        "reconcile", help="join the database against 4886/4887 and 4768 exports"
    )
    add_source_options(recon)
    recon.add_argument("--events", metavar="CSV", required=True, help="4886/4887 export")
    recon.add_argument("--auth", metavar="CSV", required=True, help="4768 export")
    recon.add_argument(
        "--template-flags",
        metavar="JSON|CSV",
        default=None,
        help="template name to template flags (MS-CRTD 2.4) map, for DONOTPERSISTINDB",
    )
    recon.add_argument(
        "--donotpersist-flag",
        type=lambda text: int(text, 0),
        default=DONOTPERSIST_FLAG,
        help="DONOTPERSISTINDB bit (default 0x1000; 0x400 on pre-2022 docs)",
    )
    recon.add_argument("--json", action="store_true", help="JSON output")
    recon.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="exit 1 when at least one finding is produced",
    )
    recon.set_defaults(func=command_reconcile)

    return parser


def _open(args: argparse.Namespace) -> EseSource:
    path = args.fixture if getattr(args, "fixture", None) else args.edb
    kind = "fixture" if getattr(args, "fixture", None) else getattr(args, "source_kind", None)
    return open_source(path, kind)


def _print_warnings(warnings: Sequence[str]) -> None:
    for warning in warnings[:20]:
        print(f"certlog: warning: {warning}", file=sys.stderr)
    if len(warnings) > 20:
        print(f"certlog: warning: {len(warnings) - 20} more warnings suppressed", file=sys.stderr)


def _emit_json(document: Any) -> None:
    print(json.dumps(document, indent=2, ensure_ascii=False, default=str))


def command_schema(args: argparse.Namespace) -> int:
    with _open(args) as source:
        description = source.describe()
        if args.count:
            for table in description["tables"]:
                table["rows"] = source.row_count(table["name"])
        if args.json:
            _emit_json(description)
            return 0
        print(f"source: {description['path']} ({description['kind']})")
        for table in description["tables"]:
            rows = f", rows={table['rows']}" if "rows" in table else ""
            print(f"\ntable {table['name']}{rows}")
            for column in table["columns"]:
                print(f"  {column}")
        return 0


def command_dump(args: argparse.Namespace) -> int:
    with _open(args) as source:
        records, warnings = load_requests(source)
    _print_warnings(warnings)

    if args.limit is not None:
        records = records[: max(args.limit, 0)]

    lines = [
        json.dumps(record.to_dict(include_der=args.include_der, include_raw=args.include_raw),
                   ensure_ascii=False, default=str)
        for record in records
    ]
    payload = "\n".join(lines)
    if payload:
        payload += "\n"

    if args.jsonl == "-":
        sys.stdout.write(payload)
    else:
        Path(args.jsonl).write_text(payload, encoding="utf-8")
        print(f"certlog: wrote {len(records)} rows to {args.jsonl}", file=sys.stderr)
    return 0


def command_report(args: argparse.Namespace) -> int:
    with _open(args) as source:
        records, warnings = load_requests(source)
        source_name = str(source.path)
    _print_warnings(warnings)

    findings = analyse(records)
    if args.json:
        _emit_json(
            {
                "source": source_name,
                "requests": len(records),
                "with_certificate": sum(1 for record in records if record.cert is not None),
                "findings": [finding.to_dict() for finding in findings],
            }
        )
    else:
        sys.stdout.write(render_report(source_name, records, findings))

    if args.fail_on_findings and findings:
        return 1
    return 0


def command_reconcile(args: argparse.Namespace) -> int:
    with _open(args) as source:
        records, warnings = load_requests(source)
        source_name = str(source.path)
    _print_warnings(warnings)

    ca_events = read_ca_events(args.events)
    auth_events = read_auth_events(args.auth)
    template_flags = load_template_flags(args.template_flags) if args.template_flags else {}

    findings, stats = reconcile(
        records,
        ca_events,
        auth_events,
        template_flags=template_flags,
        donotpersist_flag=args.donotpersist_flag,
    )

    if args.json:
        _emit_json(
            {
                "source": source_name,
                "stats": stats.to_dict(),
                "findings": [finding.to_dict() for finding in findings],
            }
        )
    else:
        sys.stdout.write(render_reconcile(findings, stats))

    if args.fail_on_findings and findings:
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except (SourceError, SchemaError, EventError, OSError) as exc:
        print(f"certlog: {exc}", file=sys.stderr)
        return 1
