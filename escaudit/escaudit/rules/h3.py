"""H3: EDITF_ATTRIBUTEEKU lets the request choose the EKU."""

from __future__ import annotations

from ..constants import EDITF_ATTRIBUTEEKU, EDIT_FLAGS, decode_mask
from ..model import cfg_int
from .base import Context, Finding, evidence

RULE_ID = "H3"
TITLE = "CA accepts CertificateUsage request attributes (arbitrary EKU)"
SEVERITY = "HIGH"


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for ca in ctx.cas:
        flags = cfg_int(ca, "edit_flags", "EditFlags", default=-1)
        if flags < 0:
            ctx.note_unassessable(RULE_ID, f"EditFlags not collected for CA {ca.get('name')}")
            continue
        if not flags & EDITF_ATTRIBUTEEKU:
            continue
        findings.append(
            Finding(
                id=RULE_ID,
                title=TITLE,
                severity=SEVERITY,
                confidence="confirmed",
                asset_type="ca",
                asset=str(ca.get("name")),
                evidence=[
                    evidence("EditFlags", flags, ", ".join(decode_mask(flags, EDIT_FLAGS))),
                    evidence(
                        "EDITF_ATTRIBUTEEKU",
                        hex(EDITF_ATTRIBUTEEKU),
                        "set: CertificateUsage:OID,... in the request builds the EKU extension",
                    ),
                ],
                preconditions_unmet=["any published template with Enroll suffices; no further template condition is required"],
                recommendation="Clear EDITF_ATTRIBUTEEKU (0x8000) on enterprise CAs; it is a standalone-CA feature.",
                references=["research/new-attack-surface.md H3"],
            )
        )
    return findings
