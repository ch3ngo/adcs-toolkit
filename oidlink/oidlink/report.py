"""Human table and JSON output."""

from __future__ import annotations

import json


def render_json(document: dict) -> str:
    return json.dumps(document, indent=2, sort_keys=False)


def render_table(document: dict) -> str:
    summary = document.get("summary") or {}
    counts = summary.get("by_severity") or {}
    tail = ", ".join(f"{name} {counts[name]}" for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") if counts.get(name))
    header = f"oidlink: {summary.get('total', 0)} finding(s)" + (f" ({tail})" if tail else "")
    lines = [header]
    ca = document.get("ca") or {}
    ca_policies = ca.get("ca_certificate_policy_oids") or []
    lines.append(
        f"domain: {document.get('domain') or '-'}  CA: {ca.get('name') or '-'}  "
        f"CA certificate policies: {', '.join(ca_policies) if ca_policies else '-'}"
    )

    findings = document.get("findings") or []
    lines.append("")
    lines.append("FINDINGS")
    if not findings:
        lines.append("  No findings.")
    else:
        lines.extend(
            _table(
                ("SEVERITY", "KIND", "TEMPLATE", "OID", "GROUP", "DETAIL"),
                [
                    (
                        finding.get("severity") or "",
                        finding.get("kind") or "",
                        finding.get("template") or "-",
                        _oid_cell(finding),
                        finding.get("group_name") or finding.get("group") or "-",
                        _detail(finding),
                    )
                    for finding in findings
                ],
            )
        )

    templates = document.get("templates") or []
    lines.append("")
    lines.append("TEMPLATES")
    if not templates:
        lines.append("  (none)")
    else:
        lines.extend(
            _table(
                ("NAME", "FLAGS", "POLICIES", "LINKED", "ENROLLABLE BY", "PUBLISHED", "CLIENT AUTH"),
                [
                    (
                        template.get("name") or "-",
                        template.get("flags_hex") or "0x00000000",
                        ", ".join(template.get("policy_oids") or []) or "-",
                        ", ".join(template.get("linked_policy_oids") or []) or "-",
                        ", ".join(template.get("enrollable_by") or []) or ("unknown" if not template.get("acl_known") else "-"),
                        _published(template.get("published")),
                        "yes" if template.get("client_auth") else "no",
                    )
                    for template in templates
                ],
            )
        )

    oids = document.get("oids") or []
    lines.append("")
    lines.append("OID OBJECTS")
    if not oids:
        lines.append("  (none)")
    else:
        lines.extend(
            _table(
                ("OID", "NAME", "LINK GROUP", "MEMBERS", "SCOPE", "EMITTED BY"),
                [
                    (
                        oid.get("oid") or "-",
                        oid.get("display_name") or oid.get("cn") or "-",
                        oid.get("group_name") or oid.get("link_group") or ("-" if oid.get("linked") is False else "?"),
                        str(oid.get("group_members")) if oid.get("group_members") is not None else ("-" if oid.get("linked") is False else "?"),
                        oid.get("group_scope") or ("-" if oid.get("linked") is False else "?"),
                        _emitted(oid),
                    )
                    for oid in oids
                ],
            )
        )

    unassessable = document.get("unassessable") or []
    if unassessable:
        lines.append("")
        lines.append("NOT ASSESSABLE")
        for item in unassessable:
            lines.append(f"  {item.get('id')}: {item.get('reason')}")
    return "\n".join(lines)


def _table(headers: tuple, rows: list[tuple]) -> list[str]:
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(str(cell)))
    output = ["  " + "  ".join(headers[i].ljust(widths[i]) for i in range(len(headers))).rstrip()]
    output.append("  " + "  ".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        output.append("  " + "  ".join(str(row[i]).ljust(widths[i]) for i in range(len(headers))).rstrip())
    return output


def _oid_cell(finding: dict) -> str:
    if finding.get("oid"):
        return str(finding["oid"])
    if finding.get("oids"):
        return ", ".join(finding["oids"])
    return "-"


def _published(value) -> str:
    if value is None:
        return "unknown"
    return "yes" if value else "no"


def _emitted(oid: dict) -> str:
    parts = []
    templates = oid.get("emitted_templates") or []
    if templates:
        parts.append("templates: " + ", ".join(templates))
    if oid.get("emitted_by_ca_certificate"):
        parts.append("CA certificate")
    if oid.get("issued_certificates"):
        parts.append(f"issued certs: {oid['issued_certificates']}")
    return "; ".join(parts) or "-"


def _detail(finding: dict) -> str:
    kind = finding.get("kind")
    if kind == "esc13_link":
        return (
            f"enrollable by {', '.join(finding.get('enrollable_by') or []) or '-'}; "
            f"published={_published(finding.get('published'))}; "
            f"client_auth={'yes' if finding.get('client_auth') else 'no'}; "
            f"emits_by_default={'yes' if finding.get('emits_by_default') else 'no'}"
        )
    if kind == "link_on_emitted_oid":
        emitted = finding.get("emitted_by") or {}
        return (
            f"reasons={', '.join(finding.get('reasons') or [])}; "
            f"templates={', '.join(emitted.get('templates') or []) or '-'}; "
            f"ca_cert={emitted.get('ca_certificate')}; issued={emitted.get('issued_certificates')}"
        )
    if kind == "nonempty_link_group":
        return (
            f"members={finding.get('group_members')}; scope={finding.get('group_scope')}; "
            f"expected Universal={finding.get('scope_ok')}; oids={', '.join(finding.get('oids') or [])}"
        )
    if kind == "template_0x20000_selectable_policy":
        return (
            f"selectable, not emitted unless requested; "
            f"enrollable by {', '.join(finding.get('enrollable_by') or []) or '-'}; "
            f"client_auth={'yes' if finding.get('client_auth') else 'no'}"
        )
    return ""


__all__ = ["render_json", "render_table"]
