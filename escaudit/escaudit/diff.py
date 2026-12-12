"""Report diff: what changed between two analyses."""

from __future__ import annotations

from datetime import datetime, timezone


def _key(finding: dict) -> tuple:
    return (
        str(finding.get("id", "")),
        str(finding.get("asset_type", "")),
        str(finding.get("asset", "")),
        str(finding.get("principal") or ""),
    )


def diff_reports(baseline: dict, current: dict) -> dict:
    old = {_key(f): f for f in baseline.get("findings") or []}
    new = {_key(f): f for f in current.get("findings") or []}

    added = [_item(new[key]) for key in sorted(new) if key not in old]
    removed = [_item(old[key]) for key in sorted(old) if key not in new]
    changed = []
    for key in sorted(new):
        if key not in old:
            continue
        before, after = old[key], new[key]
        if before.get("severity") != after.get("severity") or before.get("confidence") != after.get("confidence"):
            item = _item(after)
            item["from_severity"] = before.get("severity")
            item["to_severity"] = after.get("severity")
            item["from_confidence"] = before.get("confidence")
            item["to_confidence"] = after.get("confidence")
            changed.append(item)

    return {
        "schema_version": baseline.get("schema_version") or current.get("schema_version"),
        "tool": "escaudit",
        "kind": "diff",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "baseline_source": baseline.get("source"),
        "current_source": current.get("source"),
        "summary": {
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
            "baseline_total": len(old),
            "current_total": len(new),
        },
        "added": added,
        "removed": removed,
        "changed": changed,
    }


def _item(finding: dict) -> dict:
    return {
        "id": finding.get("id"),
        "asset_type": finding.get("asset_type"),
        "asset": finding.get("asset"),
        "principal": finding.get("principal"),
        "severity": finding.get("severity"),
        "confidence": finding.get("confidence"),
        "title": finding.get("title"),
    }
