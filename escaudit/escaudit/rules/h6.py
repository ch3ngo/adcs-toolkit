"""H6: renewal ignores the Enroll ACE and manager approval."""

from __future__ import annotations

from ..constants import ENROLLMENT_FLAGS, decode_mask
from ..model import enrollment_flags
from .base import Context, Finding, evidence

RULE_ID = "H6"
TITLE = "Renewal bypasses Enroll permission or manager approval"
SEVERITY = "HIGH"

FLAGS = 0x00000040 | 0x00010000


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for template in ctx.templates:
        flags = enrollment_flags(template)
        if not flags & FLAGS:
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
                evidence=[
                    evidence("msPKI-Enrollment-Flag", flags, ", ".join(decode_mask(flags, ENROLLMENT_FLAGS))),
                    evidence(
                        "renewal_semantics",
                        "ACL and approval skipped",
                        "0x10000 drops the Enroll check, 0x40 drops the signature rules and CT_FLAG_PEND_ALL_REQUESTS",
                    ),
                ],
                preconditions_unmet=["one certificate already issued to the attacker from this template is required"],
                recommendation="Clear 0x40 and 0x10000 and revoke existing certificates from the template; removing the ACE or adding approval does not stop renewal on its own.",
                references=["research/new-attack-surface.md H6"],
            )
        )
    return findings
