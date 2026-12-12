"""ESC17: server authentication plus enrollee-supplied subject."""

from __future__ import annotations

from ..model import name_flags
from .base import (
    Context,
    Finding,
    evidence,
    no_approval,
    no_ra_signature,
    server_auth_eku,
    supplies_subject,
)

RULE_ID = "ESC17"
TITLE = "Enrollee supplies subject and the template is usable as a TLS server"
SEVERITY = "HIGH"


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for template in ctx.templates:
        if not supplies_subject(template):
            continue
        oid = server_auth_eku(template)
        if oid is None:
            continue
        if not no_approval(template) or not no_ra_signature(template):
            continue
        principals = ctx.enroll_principals(template)
        if not principals:
            continue
        if ctx.doc.has_ca_data() and not ctx.published_on(template):
            continue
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
                    evidence(
                        "msPKI-Certificate-Name-Flag",
                        name_flags(template),
                        "CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT (0x1) is set",
                    ),
                    evidence("EKU", oid, "server-authentication-capable"),
                    evidence("nTSecurityDescriptor", principals, "Enroll granted to low-privileged principal(s)"),
                ],
                preconditions_unmet=["a service worth impersonating and a redirection path (DNS, ARP or relay) were not tested"],
                recommendation="Remove CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT from every server-authentication template; treat internal CA trust as a client-trust boundary.",
                references=["research/esc17plus.md"],
            )
        )
    return findings
