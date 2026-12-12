"""H5: EDITF_ATTRIBUTEENDDATE lets the requester choose the expiry."""

from __future__ import annotations

from ..constants import EDITF_ATTRIBUTEENDDATE, EDIT_FLAGS, decode_mask
from ..model import cfg_int
from .base import Context, Finding, evidence

RULE_ID = "H5"
TITLE = "CA accepts ValidityPeriod and ExpirationDate request attributes"
SEVERITY = "MEDIUM"


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for ca in ctx.cas:
        flags = cfg_int(ca, "edit_flags", "EditFlags", default=-1)
        if flags < 0:
            ctx.note_unassessable(RULE_ID, f"EditFlags not collected for CA {ca.get('name')}")
            continue
        if not flags & EDITF_ATTRIBUTEENDDATE:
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
                        "EDITF_ATTRIBUTEENDDATE",
                        hex(EDITF_ATTRIBUTEENDDATE),
                        "set: notAfter comes from the request instead of the template",
                    ),
                ],
                preconditions_unmet=["the effective ceiling (CA certificate notAfter, template validity caps) was not measured"],
                recommendation="Clear EDITF_ATTRIBUTEENDDATE (0x20) and shorten the CA certificate lifetime if long-lived leaf certificates matter.",
                references=["research/new-attack-surface.md H5"],
            )
        )
    return findings
