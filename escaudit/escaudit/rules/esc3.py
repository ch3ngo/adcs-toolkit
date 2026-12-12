"""ESC3: enrollment agent template plus an agent-accepting target template."""

from __future__ import annotations

from ..constants import OID_CERT_REQUEST_AGENT
from .base import (
    Context,
    Finding,
    accepts_agent_target,
    agent_eku,
    auth_eku,
    evidence,
    no_approval,
    no_ra_signature,
)

RULE_ID = "ESC3"
TITLE = "Enrollment agent certificate usable against an authentication target"
SEVERITY = "HIGH"


def evaluate(ctx: Context) -> list[Finding]:
    targets = [
        template
        for template in ctx.templates
        if auth_eku(template) is not None
        and no_approval(template)
        and accepts_agent_target(template)
        and ctx.enroll_principals(template)
        and (not ctx.doc.has_ca_data() or ctx.published_on(template))
    ]
    if not targets:
        return []

    findings: list[Finding] = []
    for agent in ctx.templates:
        if not agent_eku(agent) or not no_approval(agent) or not no_ra_signature(agent):
            continue
        principals = ctx.enroll_principals(agent)
        if not principals:
            continue
        if ctx.doc.has_ca_data() and not ctx.published_on(agent):
            continue
        findings.append(
            Finding(
                id=RULE_ID,
                title=TITLE,
                severity=SEVERITY,
                confidence="confirmed",
                asset_type="template",
                asset=str(agent.get("name")),
                principal=principals[0],
                evidence=[
                    evidence(
                        "pKIExtendedKeyUsage",
                        OID_CERT_REQUEST_AGENT,
                        "Certificate Request Agent EKU",
                    ),
                    evidence(
                        "nTSecurityDescriptor",
                        principals,
                        "Enroll granted to low-privileged principal(s) on the agent template",
                    ),
                    evidence(
                        "target_templates",
                        [str(t.get("name")) for t in targets],
                        "targets accept an agent signature and issue an authentication EKU",
                    ),
                ],
                recommendation="Restrict the Certificate Request Agent templates to the helpdesk tier and configure CA enrollment agent restrictions.",
                references=["research/esc3.md"],
            )
        )
    return findings
