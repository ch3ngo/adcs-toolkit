"""Run every rule over a collected document and build the report."""

from __future__ import annotations

from datetime import datetime, timezone

from . import SCHEMA_VERSION, __version__
from .model import Document
from .rules import RULE_IDS, Context, evaluate_all
from .rules.base import SEVERITIES

SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}


def analyze(doc: Document, source: str | None = None) -> dict:
    ctx = Context(doc)
    findings = evaluate_all(ctx)
    findings.sort(key=lambda f: (SEVERITY_RANK.get(f.severity, 99), f.id, f.asset.lower()))

    by_severity = {name: 0 for name in SEVERITIES}
    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1

    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "escaudit",
        "tool_version": __version__,
        "kind": "analysis",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": {
            "file": source,
            "domain": doc.domain,
            "forest": doc.forest,
            "collected_at": doc.collected_at,
        },
        "summary": {
            "total": len(findings),
            "by_severity": by_severity,
            "unassessable": len(ctx.unassessable),
            "rules_run": len(RULE_IDS),
        },
        "findings": [finding.to_dict() for finding in findings],
        "unassessable": ctx.unassessable,
    }
