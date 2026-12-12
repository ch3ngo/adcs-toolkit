"""ESC9: CT_FLAG_NO_SECURITY_EXTENSION on an authentication template."""

from __future__ import annotations

from ..constants import ENROLLMENT_FLAGS, decode_mask
from ..model import enrollment_flags
from .base import Context, Finding, auth_eku, evidence, no_approval

RULE_ID = "ESC9"
TITLE = "Template suppresses the SID security extension"
SEVERITY = "HIGH"
FLAG = 0x00080000


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for template in ctx.templates:
        flags = enrollment_flags(template)
        if not flags & FLAG:
            continue
        if auth_eku(template) is None or not no_approval(template):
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
                        "msPKI-Enrollment-Flag",
                        flags,
                        ", ".join(decode_mask(flags, ENROLLMENT_FLAGS)),
                    ),
                    evidence(
                        "1.3.6.1.4.1.311.25.2",
                        "absent",
                        "issued certificates carry no strong SID mapping",
                    ),
                    evidence("nTSecurityDescriptor", principals, "Enroll granted to low-privileged principal(s)"),
                ],
                preconditions_unmet=[]
                if ctx.dc_config
                else ["DC mapping state not collected: needs StrongCertificateBindingEnforcement 0/1 or CertificateMappingMethods 0x4"],
                recommendation="Clear CT_FLAG_NO_SECURITY_EXTENSION; the flag exists only for legacy clients that cannot parse the extension.",
                references=["research/esc9.md"],
            )
        )
    return findings
