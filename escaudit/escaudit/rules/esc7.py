"""ESC7: ManageCA or ManageCertificates held by a low-privileged principal."""

from __future__ import annotations

from ..acl import GENERIC_ALL, Acl
from ..constants import CA_ACCESS_ADMIN, CA_ACCESS_OFFICER
from .base import Context, Finding, evidence

RULE_ID = "ESC7"
TITLE = "CA administration right held by a low-privileged principal"
SEVERITY = "CRITICAL"


def _mask(ace: dict) -> int:
    try:
        return int(ace.get("mask") or 0)
    except (TypeError, ValueError):
        return 0


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for ca in ctx.cas:
        acl = Acl.from_object(ca)
        manage_ca = set(acl.grants("manage_ca", ctx.low_priv))
        manage_certificates = set(acl.grants("manage_certificates", ctx.low_priv))
        manage_ca |= {str(x) for x in ca.get("manage_ca_principals") or []}
        manage_certificates |= {str(x) for x in ca.get("manage_certificates_principals") or []}

        # Raw access masks, for documents that carry the CA security descriptor
        # without decoded role names. See the UNVERIFIED note on CA_ACCESS_*.
        mask_ca = set(
            acl.holders(
                lambda ace: bool(_mask(ace) & GENERIC_ALL or _mask(ace) & CA_ACCESS_ADMIN),
                ctx.low_priv,
            )
        )
        mask_certificates = set(
            acl.holders(
                lambda ace: bool(_mask(ace) & GENERIC_ALL or _mask(ace) & CA_ACCESS_OFFICER),
                ctx.low_priv,
            )
        )
        mask_derived = bool((mask_ca - manage_ca) or (mask_certificates - manage_certificates))
        manage_ca |= mask_ca
        manage_certificates |= mask_certificates

        if not manage_ca and not manage_certificates:
            continue
        severity = "CRITICAL" if manage_ca else "MEDIUM"
        evidence_items = []
        if manage_ca:
            evidence_items.append(
                evidence(
                    "nTSecurityDescriptor",
                    sorted(manage_ca),
                    "ManageCA: publish templates, add officers, change CA flags",
                )
            )
        if manage_certificates:
            evidence_items.append(
                evidence(
                    "nTSecurityDescriptor",
                    sorted(manage_certificates),
                    "ManageCertificates: approve pending requests",
                )
            )
        preconditions = []
        if not manage_ca:
            preconditions.append("officer-only: escalation needs a pending request for a privileged target")
        if mask_derived:
            preconditions.append(
                "CA role derived from a raw access mask; the CA_ACCESS_* mapping is UNVERIFIED until checked against certutil -getreg CA\\Security"
            )
        findings.append(
            Finding(
                id=RULE_ID,
                title=TITLE,
                severity=severity,
                confidence="confirmed",
                asset_type="ca",
                asset=str(ca.get("name")),
                principal=sorted(manage_ca or manage_certificates)[0],
                evidence=evidence_items,
                preconditions_unmet=preconditions,
                recommendation="Remove the CA role from non-tier-0 principals and review the registry copy of the CA security descriptor for divergence (H11).",
                references=["research/esc7.md"],
            )
        )
    return findings
