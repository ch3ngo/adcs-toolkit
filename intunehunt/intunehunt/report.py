"""Console table and JSON rendering."""

from __future__ import annotations

import json
from typing import Any, Iterable

from .rules import Evaluation, max_severity

COLUMNS = (
    ("PROFILE", "profile", 26),
    ("TEMPLATE", "template", 18),
    ("SPOOFABLE FIELD", "spoof", 54),
    ("SAN DOMAIN", "san_domain", 16),
    ("DOMAIN MATCH", "domain_match", 12),
    ("ESC1", "esc1", 5),
    ("ENROLL", "enroll", 7),
    ("gMSA", "gmsa", 5),
    ("SEVERITY", "severity", 8),
)


def _cell(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value)


def _row(evaluation: Evaluation) -> list[str]:
    spoof = None
    if evaluation.spoofable_token:
        spoof = f"{evaluation.spoofable_token} ({evaluation.spoofable_field})"
    return [
        evaluation.profile,
        evaluation.template,
        spoof,
        evaluation.san_domain,
        evaluation.domain_match,
        evaluation.template_esc1,
        evaluation.connector_enroll,
        evaluation.gmsa,
        evaluation.severity,
    ]


def render_table(findings: Iterable[Evaluation]) -> str:
    findings = list(findings)
    if not findings:
        return "No exploitable profiles found."

    rows = [_row(item) for item in findings]
    widths = []
    for index, (title, _key, width) in enumerate(COLUMNS):
        longest = max([len(title)] + [len(_cell(row[index])) for row in rows])
        widths.append(min(max(longest, 6), width))

    def fmt(values: list[str]) -> str:
        parts = []
        for index, value in enumerate(values):
            text = _cell(value)
            if len(text) > widths[index]:
                text = text[: max(widths[index] - 1, 1)] + "~"
            parts.append(text.ljust(widths[index]))
        return "  ".join(parts).rstrip()

    lines = [fmt([c[0] for c in COLUMNS]), fmt(["-" * w for w in widths])]
    lines.extend(fmt(row) for row in rows)
    return "\n".join(lines)


def build_result(
    evaluations: list[Evaluation],
    domain: str | None,
    probe_result: dict[str, Any] | None = None,
    certipy_source: str | None = None,
    intune_source: str | None = None,
) -> dict[str, Any]:
    findings = [e for e in evaluations if e.exploitable]
    return {
        "tool": "intunehunt",
        "version": "0.1.0",
        "inputs": {"certipy": certipy_source, "intune": intune_source},
        "domain": domain,
        "summary": {
            "profiles_evaluated": len([e for e in evaluations if e.source == "profile"]),
            "findings": len(findings),
            "max_severity": max_severity(findings),
        },
        "findings": [e.to_dict() for e in findings],
        "evaluations": [e.to_dict() for e in evaluations],
        "probe": probe_result,
    }


def dumps(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=2, sort_keys=True)
