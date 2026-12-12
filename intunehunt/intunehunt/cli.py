"""Command line entry point for intunehunt."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from . import probe as probe_mod
from .certipy import load_certipy
from .profiles import load_profiles
from .report import build_result, dumps, render_table
from .rules import (
    Evaluation,
    evaluate_profile,
    evaluate_template_only,
    max_severity,
    meets_threshold,
)

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FINDINGS = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="intunehunt",
        description="Intune/NDES certificate configuration audit (AD CS T10, H16).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="evaluate Certipy JSON plus an optional Intune export")
    scan.add_argument("--certipy", required=True, help="certipy find -json output")
    scan.add_argument("--intune", help="Graph deviceConfigurations / configurationPolicies JSON export")
    scan.add_argument("--domain", help="on-prem AD DNS domain (default: taken from the Certipy CA DNS name)")
    scan.add_argument("--connector-account", help="Intune connector or NDES service account, e.g. LAB\\svc-ndes$")
    scan.add_argument(
        "--connector-is-gmsa",
        dest="connector_is_gmsa",
        action="store_true",
        default=None,
        help="mark the connector account as a gMSA (offline detection is not possible)",
    )
    scan.add_argument("--probe", metavar="URL", help="probe the NDES endpoints under this origin")
    scan.add_argument("--timeout", type=float, default=10.0)
    scan.add_argument("--verify-tls", action="store_true", help="verify TLS (default: off, for lab self-signed CAs)")
    scan.add_argument("--json", action="store_true", help="print JSON only")
    scan.add_argument(
        "--fail-on",
        choices=["none", "info", "low", "medium", "high", "critical"],
        default="none",
        help="exit 2 when a finding reaches this severity",
    )

    probe = sub.add_parser("probe", help="unauthenticated NDES endpoint probe")
    probe.add_argument("url")
    probe.add_argument("--timeout", type=float, default=10.0)
    probe.add_argument("--verify-tls", action="store_true")
    probe.add_argument("--json", action="store_true")

    return parser


def _print_probe(result: dict) -> None:
    print()
    print(f"NDES probe: {result['target']}")
    for check in result["checks"]:
        status = check["status"] if check["status"] is not None else check["error"]
        print(f"  {check['name']:<12} {str(status):<8} schemes={','.join(check['auth_schemes']) or '-'}")
        if check.get("ntlm"):
            ntlm = check["ntlm"]
            print(
                "    NTLM challenge: domain={0} host={1} dns_domain={2} flags={3}".format(
                    ntlm.get("domain") or "-",
                    ntlm.get("host") or "-",
                    ntlm.get("dns_domain") or "-",
                    ntlm.get("flags"),
                )
            )
        elif check.get("server"):
            print(f"    server: {check['server']}")
    if result["admin_anonymous"]:
        print("  mscep_admin answered 200 without authentication")
    if result["ntlm_negotiated"]:
        print("  NTLM was negotiated unauthenticated (information disclosure / relay surface)")


def run_scan(args: argparse.Namespace) -> int:
    data = load_certipy(args.certipy)
    domain = args.domain or data.domain

    evaluations: list[Evaluation] = []
    if args.intune:
        profiles = load_profiles(args.intune)
        for profile in profiles:
            evaluations.append(
                evaluate_profile(
                    profile,
                    data.templates,
                    domain,
                    connector_account=args.connector_account,
                    connector_is_gmsa=args.connector_is_gmsa,
                )
            )
        referenced = [p.template for p in profiles if p.template]
    else:
        referenced = []

    evaluations.extend(evaluate_template_only(data.templates, referenced))

    probe_result = None
    if args.probe:
        probe_result = probe_mod.probe(args.probe, timeout=args.timeout, verify_tls=args.verify_tls)

    result = build_result(
        evaluations,
        domain=domain,
        probe_result=probe_result,
        certipy_source=args.certipy,
        intune_source=args.intune,
    )

    if args.json:
        print(dumps(result))
    else:
        findings = [e for e in evaluations if e.exploitable]
        print(render_table(findings))
        print()
        print(
            "profiles evaluated: {0}, findings: {1}, max severity: {2}, domain: {3}".format(
                result["summary"]["profiles_evaluated"],
                result["summary"]["findings"],
                result["summary"]["max_severity"],
                domain or "unknown",
            )
        )
        if not args.intune:
            print("no Intune export supplied: only Certipy templates were evaluated")
        if probe_result:
            _print_probe(probe_result)

    severity = max_severity([e for e in evaluations if e.exploitable])
    return EXIT_FINDINGS if meets_threshold(severity, args.fail_on) else EXIT_OK


def run_probe(args: argparse.Namespace) -> int:
    result = probe_mod.probe(args.url, timeout=args.timeout, verify_tls=args.verify_tls)
    if args.json:
        print(probe_mod.dumps(result))
    else:
        _print_probe(result)
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            return run_scan(args)
        if args.command == "probe":
            return run_probe(args)
        parser.error("unknown command")
        return EXIT_ERROR
    except (OSError, ValueError) as error:
        print(f"intunehunt: {error}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
