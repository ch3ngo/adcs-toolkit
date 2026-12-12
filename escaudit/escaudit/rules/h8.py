"""H8: EDITF_ENABLELDAPREFERRALS chases referrals into trusts."""

from __future__ import annotations

from ..constants import EDITF_ENABLELDAPREFERRALS, EDIT_FLAGS, decode_mask
from ..model import cfg_int
from .base import Context, Finding, evidence

RULE_ID = "H8"
TITLE = "CA follows LDAP referrals for cross-forest enrollment"
SEVERITY = "MEDIUM"


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for ca in ctx.cas:
        flags = cfg_int(ca, "edit_flags", "EditFlags", default=-1)
        if flags < 0:
            ctx.note_unassessable(RULE_ID, f"EditFlags not collected for CA {ca.get('name')}")
            continue
        if not flags & EDITF_ENABLELDAPREFERRALS:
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
                        "EDITF_ENABLELDAPREFERRALS",
                        hex(EDITF_ENABLELDAPREFERRALS),
                        "set: identity data for cross-forest requesters is resolved from a trusted forest",
                    ),
                ],
                preconditions_unmet=["a forest trust whose trusted side the attacker controls was not assessed"],
                recommendation="Clear 0x80000 unless cross-forest enrollment is a documented requirement; audit trusts that feed this path.",
                references=["research/new-attack-surface.md H8"],
            )
        )
    return findings
