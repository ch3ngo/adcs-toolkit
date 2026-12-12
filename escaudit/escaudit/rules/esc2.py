"""ESC2: Any Purpose EKU, or no EKU at all."""

from __future__ import annotations

from ..constants import OID_ANY_PURPOSE
from ..model import ekus, has_ca_basic_constraint
from .base import Context, Finding, evidence, no_approval, no_ra_signature

RULE_ID = "ESC2"
TITLE = "Template is Any Purpose or has no EKU"
SEVERITY = "HIGH"


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for template in ctx.templates:
        values = ekus(template)
        any_purpose = not values or OID_ANY_PURPOSE in values
        if not any_purpose:
            continue
        if not no_approval(template) or not no_ra_signature(template):
            continue
        principals = ctx.enroll_principals(template)
        if not principals:
            continue
        if ctx.doc.has_ca_data() and not ctx.published_on(template):
            continue
        shape = "no EKU (subordinate-CA-like)" if not values else "Any Purpose (2.5.29.37.0)"
        extra = []
        if not values and has_ca_basic_constraint(template):
            extra.append(
                evidence(
                    "pKICriticalExtensions",
                    "2.5.29.19",
                    "basic constraints present with no EKU: the certificate can sign other certificates",
                )
            )
        findings.append(
            Finding(
                id=RULE_ID,
                title=TITLE,
                severity=SEVERITY,
                confidence="confirmed",
                asset_type="template",
                asset=str(template.get("name")),
                principal=principals[0],
                evidence=[
                    evidence("EKU", sorted(values) if values else "(none)", shape),
                    evidence(
                        "nTSecurityDescriptor",
                        principals,
                        "Enroll granted to low-privileged principal(s)",
                    ),
                    *extra,
                ],
                recommendation="Give the template an explicit EKU list, or gate enrollment to a tier that is allowed to act as an enrollment agent or subordinate CA.",
                references=["research/esc2.md"],
            )
        )
    return findings
