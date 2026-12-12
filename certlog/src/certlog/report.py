"""Static findings over the requests stored in the CA database."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from .model import RequestRecord

SUBCA_TEMPLATES: frozenset[str] = frozenset(
    {
        "subca",
        "subordinateca",
        "subordinatecertificationauthority",
        "subordinatecertificationauthorityv2",
        "crossca",
        "crosscertificationauthority",
    }
)

CODE_ORDER = (
    "SAN_DIFFERS_FROM_REQUESTER",
    "CA_TRUE_FROM_NON_SUBCA_TEMPLATE",
    "NO_SID_EXTENSION",
    "SUSPICIOUS_REQUEST_ATTRIBUTES",
)


@dataclass
class Finding:
    code: str
    severity: str
    title: str
    detail: str
    request_id: int | None = None
    serial: str | None = None
    template: str | None = None
    requester: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "request_id": self.request_id,
            "serial": self.serial,
            "template": self.template,
            "requester": self.requester,
            "evidence": self.evidence,
        }

    def line(self) -> str:
        request = f" request {self.request_id}" if self.request_id is not None else ""
        serial = f" serial {self.serial}" if self.serial else ""
        return f"[{self.severity}] {self.code}{request}{serial}: {self.detail}"


def requester_sam(requester: str) -> str:
    """Reduce ``DOMAIN\\alice`` or ``alice@domain`` to ``alice``."""
    text = (requester or "").strip()
    if "\\" in text:
        text = text.rsplit("\\", 1)[1]
    if "@" in text:
        text = text.split("@", 1)[0]
    return text.strip().lower()


def san_identities(record: RequestRecord) -> set[str]:
    """Names a SAN claims, reduced to the account part for comparison."""
    identities: set[str] = set()
    if record.cert is None:
        return identities
    for entry in record.cert.sans:
        value = entry.value.strip()
        if not value:
            continue
        if entry.form in ("upn", "email"):
            identities.add(value.split("@", 1)[0].lower())
        elif entry.form == "dns":
            identities.add(value.split(".", 1)[0].lower())
        elif entry.form == "dirname":
            match = re.search(r"CN=([^,]+)", value, re.IGNORECASE)
            if match:
                identities.add(match.group(1).strip().lower())
    return identities


def _template_key(template: str | None) -> str:
    if not template:
        return ""
    return re.sub(r"[^a-z0-9]", "", template.lower())


def analyse(records: Iterable[RequestRecord]) -> list[Finding]:
    findings: list[Finding] = []

    for record in records:
        cert = record.cert
        if cert is None:
            continue

        template = record.template or ""
        evidence = {
            "template": record.template,
            "requester": record.requester,
            "disposition": record.disposition_name,
            "not_before": record.not_before.isoformat() if record.not_before else None,
            "not_after": record.not_after.isoformat() if record.not_after else None,
        }

        # (a) issued certificate without the NTDS object SID extension
        if not cert.sid_present:
            findings.append(
                Finding(
                    code="NO_SID_EXTENSION",
                    severity="MEDIUM",
                    title="Certificate issued without the SID extension",
                    detail=(
                        "no 1.3.6.1.4.1.311.25.2 extension; strong certificate mapping "
                        "cannot bind this certificate to an account"
                    ),
                    request_id=record.request_id,
                    serial=cert.serial_hex,
                    template=record.template,
                    requester=record.requester,
                    evidence=evidence,
                )
            )

        # (b) SAN identity does not match the account that requested it
        identities = san_identities(record)
        sam = requester_sam(record.requester)
        if identities and sam and sam not in identities:
            findings.append(
                Finding(
                    code="SAN_DIFFERS_FROM_REQUESTER",
                    severity="HIGH",
                    title="SAN identity differs from the requester (ESC1 shape)",
                    detail=(
                        f"SAN {sorted(identities)!r} does not match requester "
                        f"{record.requester!r}"
                    ),
                    request_id=record.request_id,
                    serial=cert.serial_hex,
                    template=record.template,
                    requester=record.requester,
                    evidence={**evidence, "san": [entry.to_dict() for entry in cert.sans]},
                )
            )

        # (c) request attributes that redirect or reshape the issuance
        suspicious = record.attributes.suspicious
        if suspicious:
            values = {name: record.attributes.get(name) for name in suspicious}
            findings.append(
                Finding(
                    code="SUSPICIOUS_REQUEST_ATTRIBUTES",
                    severity="MEDIUM",
                    title="Request carries issuance-redirecting attributes",
                    detail="attributes present: " + ", ".join(suspicious),
                    request_id=record.request_id,
                    serial=cert.serial_hex,
                    template=record.template,
                    requester=record.requester,
                    evidence={**evidence, "attributes": values},
                )
            )

        # (d) a CA certificate from a template that is not a SubCA template.
        # Exclude the CA's own certificate: the CA publishes it into its own
        # database as a row with no template and a machine-account requester,
        # so it is CA:TRUE by definition and not an issuance anomaly.
        if (
            cert.is_ca
            and _template_key(template) not in SUBCA_TEMPLATES
            and not (not _template_key(template) and record.requester.endswith("$"))
        ):
            findings.append(
                Finding(
                    code="CA_TRUE_FROM_NON_SUBCA_TEMPLATE",
                    severity="HIGH",
                    title="CA:TRUE certificate issued from a non-SubCA template",
                    detail=(
                        f"Basic Constraints CA:TRUE with template {record.template!r}; "
                        "this is a subordinate CA certificate the template did not intend"
                    ),
                    request_id=record.request_id,
                    serial=cert.serial_hex,
                    template=record.template,
                    requester=record.requester,
                    evidence={**evidence, "path_length": cert.path_length},
                )
            )

    findings.sort(
        key=lambda item: (
            CODE_ORDER.index(item.code) if item.code in CODE_ORDER else len(CODE_ORDER),
            item.request_id if item.request_id is not None else -1,
            item.serial or "",
        )
    )
    return findings


def render_text(source_name: str, records: list[RequestRecord], findings: list[Finding]) -> str:
    with_cert = sum(1 for record in records if record.cert is not None)
    lines = [
        f"certlog report: {source_name}",
        f"requests: {len(records)}, with parsed certificate: {with_cert}",
        "",
    ]
    for finding in findings:
        lines.append(finding.line())
        if finding.template:
            lines.append(f"  template: {finding.template}")
        if finding.requester:
            lines.append(f"  requester: {finding.requester}")
        lines.append("")
    if findings:
        counts: dict[str, int] = {}
        for finding in findings:
            counts[finding.code] = counts.get(finding.code, 0) + 1
        summary = ", ".join(f"{code}={count}" for code, count in counts.items())
        lines.append(f"{len(findings)} findings ({summary})")
    else:
        lines.append("0 findings")
    return "\n".join(lines).rstrip() + "\n"
