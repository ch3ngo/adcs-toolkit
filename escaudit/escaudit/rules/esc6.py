"""ESC6: EDITF_ATTRIBUTESUBJECTALTNAME2 on the CA."""

from __future__ import annotations

from ..constants import (
    CLIENT_AUTH_EKUS,
    EDITF_ATTRIBUTESUBJECTALTNAME2,
    decode_mask,
    EDIT_FLAGS,
)
from ..model import cfg_int, ekus
from .base import Context, Finding, evidence, no_approval

RULE_ID = "ESC6"
TITLE = "CA accepts a SAN request attribute on every template"
SEVERITY = "HIGH"


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for ca in ctx.cas:
        flags = cfg_int(ca, "edit_flags", "EditFlags", default=-1)
        if flags < 0:
            ctx.note_unassessable(RULE_ID, f"EditFlags not collected for CA {ca.get('name')}")
            continue
        if not flags & EDITF_ATTRIBUTESUBJECTALTNAME2:
            continue
        published = [str(t) for t in ca.get("certificate_templates") or []]
        candidates = []
        for template in ctx.templates:
            if str(template.get("name")) not in published:
                continue
            values = ekus(template)
            if values and not (values & CLIENT_AUTH_EKUS):
                continue
            if not no_approval(template):
                continue
            candidates.append(str(template.get("name")))
        findings.append(
            Finding(
                id=RULE_ID,
                title=TITLE,
                severity=SEVERITY,
                confidence="confirmed",
                asset_type="ca",
                asset=str(ca.get("name")),
                evidence=[
                    evidence(
                        "EditFlags",
                        flags,
                        ", ".join(decode_mask(flags, EDIT_FLAGS)),
                    ),
                    evidence(
                        "EDITF_ATTRIBUTESUBJECTALTNAME2",
                        hex(EDITF_ATTRIBUTESUBJECTALTNAME2),
                        "set: san: attributes are honoured regardless of the template name flags",
                    ),
                    evidence("enrollable_auth_templates", candidates, "published templates that become ESC1-equivalent"),
                ],
                preconditions_unmet=[]
                if ctx.doc.dc_config
                else ["DC strong certificate binding state not collected: post-KB5014754 exploitation also needs ESC9/ESC16"],
                recommendation="Clear EDITF_ATTRIBUTESUBJECTALTNAME2 and restart CertSvc; audit who re-enabled it.",
                references=["research/esc6.md"],
            )
        )
    return findings
