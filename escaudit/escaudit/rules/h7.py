"""H7: renewal copies subject and SAN from the old certificate."""

from __future__ import annotations

from ..constants import NAME_FLAGS, decode_mask
from ..model import name_flags
from .base import Context, Finding, evidence

RULE_ID = "H7"
TITLE = "Renewal reuses the subject and SAN of an existing certificate"
SEVERITY = "MEDIUM"


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for template in ctx.templates:
        flags = name_flags(template)
        if not flags & 0x00000008:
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
                    evidence("msPKI-Certificate-Name-Flag", flags, ", ".join(decode_mask(flags, NAME_FLAGS))),
                    evidence(
                        "subject_source",
                        "old certificate",
                        "CT_FLAG_OLD_CERT_SUPPLIES_SUBJECT_AND_ALT_NAME (0x8)",
                    ),
                ],
                preconditions_unmet=[
                    "a certificate already held by the attacker is required",
                    "whether the CA rejects a revoked old certificate was not measured",
                ],
                recommendation="Clear 0x8 unless smart card renewal needs it, and revoke rather than only re-permission when removing a template.",
                references=["research/new-attack-surface.md H7"],
            )
        )
    return findings
