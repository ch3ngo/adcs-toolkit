"""H13: issued certificates lack revocation information or opt out of checks."""

from __future__ import annotations

from ..constants import ENROLLMENT_FLAGS, decode_mask
from ..model import enrollment_flags
from .base import Context, Finding, evidence

RULE_ID = "H13"
TITLE = "Template weakens revocation of the certificates it issues"
SEVERITY = "HIGH"


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for template in ctx.templates:
        flags = enrollment_flags(template)
        if not flags & (0x00004000 | 0x00001000):
            continue
        if ctx.doc.has_ca_data() and not ctx.published_on(template):
            continue
        principals = ctx.enroll_principals(template)
        effects = []
        severity = "MEDIUM"
        if flags & 0x00004000:
            effects.append("no AIA and no CDP in issued certificates: a soft-failing client cannot see a revocation")
            severity = "HIGH"
        if flags & 0x00001000:
            effects.append("id-pkix-ocsp-nocheck is added (OCSP signing templates)")
        findings.append(
            Finding(
                id=RULE_ID,
                title=TITLE,
                severity=severity,
                confidence="confirmed",
                asset_type="template",
                asset=str(template.get("name")),
                principal=(principals or [None])[0],
                evidence=[
                    evidence("msPKI-Enrollment-Flag", flags, ", ".join(decode_mask(flags, ENROLLMENT_FLAGS))),
                    *[evidence("effect", effect) for effect in effects],
                ],
                preconditions_unmet=["relying-party revocation behaviour (KDC, LDAPS, VPN) was not tested"],
                recommendation="Clear 0x4000 and 0x1000; keep CDP and AIA in every issued certificate so revocation can be seen.",
                references=["research/new-attack-surface.md H13"],
            )
        )
    return findings
