"""H9: enroll-on-behalf-of with zero authorized signatures."""

from __future__ import annotations

from ..constants import ENROLLMENT_FLAGS, decode_mask
from ..model import enrollment_flags, ra_signature
from .base import Context, Finding, evidence

RULE_ID = "H9"
TITLE = "Template allows enroll-on-behalf-of without an authorized signature"
SEVERITY = "HIGH"


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for template in ctx.templates:
        flags = enrollment_flags(template)
        if not flags & 0x00000800:
            continue
        if ra_signature(template) != 0:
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
                    "whether the CA trusts requestername with zero signatures is not documented; this is lab-open-questions item 6",
                ],
                evidence=[
                    evidence("msPKI-Enrollment-Flag", flags, ", ".join(decode_mask(flags, ENROLLMENT_FLAGS))),
                    evidence("msPKI-RA-Signature", 0, "no agent certificate required by the template"),
                    evidence("nTSecurityDescriptor", principals, "Enroll granted to low-privileged principal(s)"),
                ],
                recommendation="Remove CT_FLAG_ALLOW_ENROLL_ON_BEHALF_OF where it is not required, and set CA enrollment agent restrictions.",
                references=["research/new-attack-surface.md H9"],
            )
        )
    return findings
