"""Rendering: JSON document and the human table."""

from __future__ import annotations

import json

from .rules.base import SEVERITIES


def _json_default(obj):
    if isinstance(obj, (bytes, bytearray)):
        return obj.hex()
    return str(obj)


def write_json(document: dict, path: str) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, sort_keys=False, default=_json_default)
        handle.write("\n")


def render_table(report: dict) -> str:
    findings = report.get("findings") or []
    if not findings:
        return _summary_line(report) + "\n\nNo findings."

    headers = ("SEVERITY", "ID", "ASSET TYPE", "ASSET", "PRINCIPAL", "TITLE")
    rows = [
        (
            str(f.get("severity", "")),
            str(f.get("id", "")),
            str(f.get("asset_type", "")),
            str(f.get("asset", "")),
            str(f.get("principal") or "-"),
            str(f.get("title", "")),
        )
        for f in findings
    ]
    widths = [len(h) for h in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))

    lines = [_summary_line(report), ""]
    lines.append("  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)).rstrip())
    lines.append("  ".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        lines.append("  ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row)).rstrip())

    unassessable = report.get("unassessable") or []
    if unassessable:
        lines.append("")
        lines.append("Not assessable from the collected surface:")
        for item in unassessable:
            lines.append(f"  {item.get('id')}: {item.get('reason')}")
    return "\n".join(lines)


def _summary_line(report: dict) -> str:
    summary = report.get("summary") or {}
    total = summary.get("total", 0)
    counts = summary.get("by_severity") or {}
    parts = [f"{name} {counts.get(name, 0)}" for name in SEVERITIES if counts.get(name)]
    if not total:
        return "escaudit: 0 finding(s)"
    tail = ", ".join(parts) if parts else "no severity counts"
    return f"escaudit: {total} finding(s) ({tail})"


def render_diff(diff: dict) -> str:
    lines = [
        f"escaudit diff: {diff.get('summary', {}).get('added', 0)} added, "
        f"{diff.get('summary', {}).get('removed', 0)} removed, "
        f"{diff.get('summary', {}).get('changed', 0)} changed"
    ]
    for label, key in (("ADDED", "added"), ("REMOVED", "removed"), ("CHANGED", "changed")):
        items = diff.get(key) or []
        if not items:
            continue
        lines.append("")
        lines.append(label)
        for item in items:
            text = f"  {item.get('id')}  {item.get('asset_type')}  {item.get('asset')}"
            if item.get("principal"):
                text += f"  [{item['principal']}]"
            if key == "changed":
                text += f"  {item.get('from_severity')} -> {item.get('to_severity')}"
            lines.append(text)
    return "\n".join(lines)
