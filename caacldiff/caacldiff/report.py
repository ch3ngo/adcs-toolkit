"""Human table and JSON output."""

from __future__ import annotations

import json


def render_json(document: dict) -> str:
    return json.dumps(document, indent=2, sort_keys=False)


def render_table(document: dict) -> str:
    summary = document["diff"]["summary"]
    lines = [
        "caacldiff: AD {ad} ACE(s), registry {reg} ACE(s) | both {both}, AD-only {ad_only}, registry-only {reg_only}".format(
            ad=summary["ad_total"],
            reg=summary["registry_total"],
            both=summary["both"],
            ad_only=summary["ad_only"],
            reg_only=summary["registry_only"],
        )
    ]
    lines.append("state: " + ("DIVERGENCE" if document.get("has_diff") else "identical"))
    if not document.get("inputs_complete", True):
        lines[-1] = "state: INCOMPLETE (one side could not be read; diff not asserted)"
    lines.append("")

    for label, key in (("AD", "ad"), ("REGISTRY", "registry")):
        side = document.get(key) or {}
        source = (document.get("sources") or {}).get(key) or {}
        detail = _source_line(label, side, source)
        if detail:
            lines.append(detail)

    if document.get("errors"):
        lines.append("")
        for error in document["errors"]:
            lines.append(f"ERROR: {error}")

    if not document.get("inputs_complete", True):
        return "\n".join(lines)

    sections = (
        ("BOTH", document["diff"]["both"]),
        ("AD ONLY", document["diff"]["ad_only"]),
        ("REGISTRY ONLY", document["diff"]["registry_only"]),
    )
    for title, aces in sections:
        lines.append("")
        lines.append(title)
        lines.extend(_ace_table(aces))
    return "\n".join(lines)


def _source_line(label: str, side: dict, source: dict) -> str:
    offset = side.get("offset")
    prefix = side.get("prefix_bytes")
    control = side.get("control_hex")
    location = source.get("path") or source.get("host") or source.get("dc_ip") or "-"
    bits = [f"{label:<8}: {location}"]
    if offset is None:
        bits.append("offset n/a (SDDL)")
    else:
        bits.append(f"offset {offset}")
        if prefix:
            bits.append(f"prefix {prefix} byte(s)")
    if control:
        bits.append(f"control {control}")
    bits.append(f"owner {side.get('owner_sid') or '-'}")
    return "  ".join(bits)


def _ace_table(aces: list[dict]) -> list[str]:
    if not aces:
        return ["  (none)"]
    headers = ("TYPE", "MASK", "RIGHTS", "TRUSTEE SID", "NAME", "OBJECT")
    rows = [
        (
            str(ace.get("type") or "-"),
            str(ace.get("mask_hex") or f"0x{int(ace.get('mask') or 0):08x}"),
            ", ".join(ace.get("rights") or []) or "-",
            str(ace.get("trustee_sid") or "-"),
            str(ace.get("name") or "-"),
            str(ace.get("object_type") or "-"),
        )
        for ace in aces
    ]
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))
    output = ["  " + "  ".join(headers[i].ljust(widths[i]) for i in range(len(headers))).rstrip()]
    output.append("  " + "  ".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        output.append("  " + "  ".join(row[i].ljust(widths[i]) for i in range(len(headers))).rstrip())
    return output


__all__ = ["render_json", "render_table"]
