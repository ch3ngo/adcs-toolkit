"""caacldiff command line."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from . import collect, rights
from .diff import diff_aces, filter_inherited
from .report import render_json, render_table
from .sd import SecurityDescriptorError, parse_security_descriptor

SIDE_KEYS = (
    "offset",
    "prefix_bytes",
    "control_hex",
    "dacl_present",
    "sacl_present",
    "owner_sid",
    "group_sid",
    "raw_length",
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="caacldiff",
        description="Diff the CA security descriptor in the registry against the AD pKIEnrollmentService copy (T7 / H11).",
    )
    parser.add_argument("--version", action="version", version=f"caacldiff {__version__}")

    parser.add_argument("--ca-host", default=None, help="CA host for the registry half (for example CA01)")
    parser.add_argument("--ca-name", default=None, help="CA common name (for example LAB-CA01-CA)")
    parser.add_argument("--dc-ip", default=None, help="domain controller IP or hostname for the AD half")
    parser.add_argument("-u", "--username", default=None, help="user@domain or DOMAIN\\user")
    parser.add_argument("-p", "--password", default=None)

    parser.add_argument("--registry-blob", default=None, help="offline registry Security value: raw file, hex dump or certutil output")
    parser.add_argument("--ad-sd", default=None, help="offline AD nTSecurityDescriptor: .bin, hex dump or SDDL text")
    parser.add_argument("--sid-map", default=None, help="JSON object of SID -> display name for offline runs")
    parser.add_argument(
        "--no-resolve-sids",
        action="store_true",
        help="skip the LDAP name lookup even when credentials are available",
    )
    parser.add_argument(
        "--exclude-inherited",
        action="store_true",
        help="drop inherited and inherit-only ACEs before the diff (use when a clean baseline shows container noise)",
    )

    parser.add_argument("--json", action="store_true", help="print the result as JSON instead of the table")
    parser.add_argument("--json-out", default=None, help="also write the JSON result to this path")
    parser.add_argument(
        "--fail-on-diff",
        action="store_true",
        help="exit 2 when AD-only or registry-only ACEs exist",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.registry_blob:
        if not args.ad_sd and not (args.dc_ip and args.username and args.ca_name):
            parser.error("--registry-blob needs --ad-sd (offline) or --dc-ip, -u and --ca-name (live AD)")
    else:
        _require(parser, args, "ca_host", "the live registry read")
        _require(parser, args, "ca_name", "the live registry read")
    if not args.ad_sd:
        _require(parser, args, "dc_ip", "the live AD read")
        _require(parser, args, "username", "the live AD read")
        _require(parser, args, "ca_name", "the live AD read")

    try:
        document = build_document(args)
    except (OSError, ValueError, SecurityDescriptorError) as exc:
        print(f"caacldiff: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(render_json(document))
    else:
        print(render_table(document))

    if args.json_out:
        Path(args.json_out).write_text(render_json(document) + "\n", encoding="utf-8")

    if args.fail_on_diff and document["has_diff"]:
        return 2
    if document["errors"]:
        return 2
    return 0


def _require(parser, args, attribute: str, context: str) -> str:
    value = getattr(args, attribute, None)
    if not value:
        parser.error(f"--{attribute.replace('_', '-')} is required for {context}")
    return value


def build_document(args) -> dict:
    errors: list[str] = []
    sid_names = collect.load_sid_map(args.sid_map)
    sources: dict[str, dict] = {}

    ad_aces: list[dict] = []
    ad_side: dict = {}
    ad_ok = False
    if args.ad_sd:
        loaded = collect.load_ad_sd(args.ad_sd)
        sources["ad"] = {"kind": loaded["kind"], "path": loaded["path"], "sd_offset": loaded.get("sd_offset")}
        if loaded.get("error") and loaded.get("data") is None and loaded["kind"] != "sddl":
            errors.append(f"AD input: {loaded['error']}")
        ad_side = _parse_loaded(loaded)
        ad_aces = ad_side.pop("aces", [])
        ad_ok = not (loaded.get("error") and loaded.get("data") is None and loaded["kind"] != "sddl")
    else:
        live = collect.read_ad_security(args.dc_ip, args.ca_name, args.username, args.password)
        sources["ad"] = {"kind": "live", "dc_ip": args.dc_ip, "ca_name": args.ca_name}
        if live.get("error"):
            errors.append(f"AD input: {live['error']}")
        else:
            ad_side = _parse_bytes(live["data"])
            ad_aces = ad_side.pop("aces", [])
            ad_ok = True

    registry_aces: list[dict] = []
    registry_side: dict = {}
    registry_ok = False
    if args.registry_blob:
        loaded = collect.load_registry_blob(args.registry_blob)
        sources["registry"] = {"kind": loaded["kind"], "path": loaded["path"], "sd_offset": loaded.get("sd_offset")}
        if loaded.get("error") and loaded.get("data") is None:
            errors.append(f"registry input: {loaded['error']}")
        registry_side = _parse_loaded(loaded)
        registry_aces = registry_side.pop("aces", [])
        registry_ok = not (loaded.get("error") and loaded.get("data") is None)
    else:
        live = collect.read_registry_security(args.ca_host, args.ca_name, args.username, args.password)
        sources["registry"] = {"kind": "live", "host": args.ca_host, "ca_name": live.get("ca_name") or args.ca_name}
        args.ca_name = live.get("ca_name") or args.ca_name
        if live.get("error"):
            errors.append(f"registry input: {live['error']}")
        else:
            registry_side = _parse_bytes(live["data"])
            registry_aces = registry_side.pop("aces", [])
            registry_ok = True

    if args.exclude_inherited:
        ad_aces = filter_inherited(ad_aces)
        registry_aces = filter_inherited(registry_aces)

    missing = [
        ace.get("trustee_sid")
        for ace in ad_aces + registry_aces
        if ace.get("trustee_sid") and not collect.well_known_name(ace["trustee_sid"]) and ace["trustee_sid"] not in sid_names
    ]
    if missing and args.dc_ip and args.username and not args.no_resolve_sids:
        sid_names.update(collect.resolve_sids(args.dc_ip, args.username, args.password, missing))

    for ace in ad_aces + registry_aces:
        sid = ace.get("trustee_sid")
        ace["name"] = sid_names.get(sid) or collect.well_known_name(sid)
        decoded = rights.decode_mask(ace.get("mask") or 0)
        ace["rights"] = rights.right_names(ace.get("mask") or 0)
        ace["mask_hex"] = decoded["hex"]
        ace["has_unknown_bits"] = decoded["has_unknown"]

    for side, aces in ((ad_side, ad_aces), (registry_side, registry_aces)):
        side["aces"] = aces
        side["ace_count"] = len(aces)

    diff = diff_aces(ad_aces, registry_aces)
    complete = ad_ok and registry_ok
    return {
        "tool": "caacldiff",
        "version": __version__,
        "sources": sources,
        "options": {
            "exclude_inherited": bool(args.exclude_inherited),
            "sid_map": args.sid_map,
        },
        "ad": ad_side,
        "registry": registry_side,
        "diff": diff,
        "inputs_complete": complete,
        "has_diff": bool(diff["has_diff"] and complete),
        "errors": errors,
    }


def _parse_loaded(loaded: dict) -> dict:
    if loaded["kind"] == "sddl":
        return {
            "offset": None,
            "prefix_bytes": None,
            "control_hex": None,
            "dacl_present": True,
            "sacl_present": None,
            "owner_sid": None,
            "group_sid": None,
            "raw_length": len(loaded.get("sddl") or ""),
            "aces": loaded.get("aces") or [],
        }
    return _parse_bytes(loaded["data"])


def _parse_bytes(data: bytes | None) -> dict:
    if data is None:
        return {"aces": []}
    parsed = parse_security_descriptor(data)
    side = {key: parsed.get(key) for key in SIDE_KEYS}
    side["aces"] = parsed["aces"]
    return side


__all__ = ["build_document", "build_parser", "main"]
