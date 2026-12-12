"""ESC15: schema v1 template, CVE-2024-49019 application policy injection."""

from __future__ import annotations

from ..model import name_flags
from .base import (
    Context,
    Finding,
    evidence,
    is_schema_v1,
    no_approval,
    no_ra_signature,
    supplies_subject,
)

RULE_ID = "ESC15"
TITLE = "Schema v1 template can carry an attacker-chosen application policy"
SEVERITY = "MEDIUM"


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for template in ctx.templates:
        if not is_schema_v1(template):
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
                confidence="latent",
                asset_type="template",
                asset=str(template.get("name")),
                principal=principals[0],
                preconditions_unmet=[
                    "CA patch level for CVE-2024-49019 was not collected; the request-side injection only works on an unpatched CA",
                ],
                evidence=[
                    evidence("msPKI-Template-Schema-Version", 1, "schema v1: no Application Policy extension is enforced"),
                    evidence(
                        "msPKI-Certificate-Name-Flag",
                        name_flags(template),
                        "supplies_subject=%s" % supplies_subject(template),
                    ),
                    evidence("nTSecurityDescriptor", principals, "Enroll granted to low-privileged principal(s)"),
                ],
                recommendation="Upgrade or clone the template to schema v2+, and confirm the CA is patched for CVE-2024-49019.",
                references=["research/esc15.md"],
            )
        )
    return findings
