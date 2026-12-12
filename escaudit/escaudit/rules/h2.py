"""H2: template flags carry CT_FLAG_DONOTPERSISTINDB."""

from __future__ import annotations

from ..constants import TEMPLATE_FLAGS, decode_mask
from ..model import template_flags
from .base import Context, Finding, evidence

RULE_ID = "H2"
TITLE = "Issued certificates are withheld from the CA database"
SEVERITY = "HIGH"


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for template in ctx.templates:
        flags = template_flags(template)
        if not flags & 0x00001000:
            continue
        principals = ctx.enroll_principals(template)
        writers = ctx.dangerous_template_principals(template)
        preconditions: list[str] = []
        if ctx.doc.has_ca_data() and not ctx.published_on(template):
            preconditions.append("template is not published on any collected CA")
        if not principals and not writers:
            preconditions.append("no low-privileged Enroll and no flag writer found")
        findings.append(
            Finding(
                id=RULE_ID,
                title=TITLE,
                severity=SEVERITY,
                confidence="confirmed",
                asset_type="template",
                asset=str(template.get("name")),
                principal=(principals or writers or [None])[0],
                preconditions_unmet=preconditions,
                evidence=[
                    evidence("flags", flags, ", ".join(decode_mask(flags, TEMPLATE_FLAGS))),
                    evidence(
                        "Request table",
                        "no record",
                        "issued certificates from this template cannot be revoked through the CA",
                    ),
                    evidence("nTSecurityDescriptor", principals or "none", "Enroll granted to low-privileged principal(s)"),
                ],
                recommendation="Clear CT_FLAG_DONOTPERSISTINDB (0x1000); reconcile 4886 issue events against the Request table to find certificates already issued this way.",
                references=["research/new-attack-surface.md H2"],
            )
        )
    return findings
