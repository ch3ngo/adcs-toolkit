"""ESC1: enrollee supplies the subject and the template authenticates."""

from __future__ import annotations

from ..model import name_flags
from .base import (
    Context,
    Finding,
    auth_eku,
    evidence,
    no_approval,
    no_ra_signature,
    supplies_subject,
)

RULE_ID = "ESC1"
TITLE = "Enrollee supplies subject and the template authenticates"
SEVERITY = "CRITICAL"


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for template in ctx.templates:
        if not supplies_subject(template):
            continue
        if auth_eku(template) is None:
            continue
        if not no_approval(template) or not no_ra_signature(template):
            continue
        principals = ctx.enroll_principals(template)
        if not principals:
            continue
        preconditions: list[str] = []
        if not ctx.doc.has_ca_data():
            preconditions.append("CA publishing list not collected: template may not be published")
        elif not ctx.published_on(template):
            continue  # not published on any CA, not currently exploitable
        findings.append(
            Finding(
                id=RULE_ID,
                title=TITLE,
                severity=SEVERITY,
                confidence="confirmed",
                asset_type="template",
                asset=str(template.get("name")),
                principal=principals[0],
                preconditions_unmet=preconditions,
                evidence=[
                    evidence(
                        "msPKI-Certificate-Name-Flag",
                        name_flags(template),
                        "CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT (0x1) is set: the requester chooses the subject and SAN",
                    ),
                    evidence("EKU", auth_eku(template), "authentication-capable EKU present"),
                    evidence(
                        "nTSecurityDescriptor",
                        principals,
                        "Enroll granted to low-privileged principal(s)",
                    ),
                    evidence("published_on", ctx.published_on(template) or "unknown"),
                ],
                recommendation="Remove CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT, or restrict Enroll to a dedicated enrollment tier and require manager approval.",
                references=["research/esc1.md"],
            )
        )
    return findings
