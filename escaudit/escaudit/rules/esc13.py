"""ESC13: issuance policy OID linked to a group, emitted by an enrollable template."""

from __future__ import annotations

from ..model import template_policy_oids
from .base import Context, Finding, auth_eku, evidence, no_approval

RULE_ID = "ESC13"
TITLE = "Group-linked issuance policy OID reachable through enrollment"
SEVERITY = "HIGH"


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for oid_object in ctx.oids:
        group_link = oid_object.get("group_link") or oid_object.get("msDS-OIDToGroupLink")
        if not group_link:
            continue
        oid_value = str(oid_object.get("oid") or oid_object.get("name") or "")
        if not oid_value:
            continue
        for template in ctx.templates:
            if oid_value not in template_policy_oids(template):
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
                    asset_type="oid",
                    asset=oid_value,
                    principal=principals[0],
                    evidence=[
                        evidence("msDS-OIDToGroupLink", group_link, "the KDC injects this group's SID into the PAC"),
                        evidence("msPKI-Certificate-Policy", oid_value, f"emitted by template {template.get('name')}"),
                        evidence("nTSecurityDescriptor", principals, "Enroll granted to low-privileged principal(s)"),
                    ],
                    recommendation="Remove the OID-to-group link, or stop issuing the policy to principals who should not receive the group.",
                    references=["research/esc13.md"],
                )
            )
    return findings
