"""ESC4: a low-privileged principal can rewrite the template."""

from __future__ import annotations

from ..acl import Acl
from .base import Context, Finding, evidence

RULE_ID = "ESC4"
TITLE = "Template object is writable by a low-privileged principal"
SEVERITY = "HIGH"

_ORDER = ("generic_all", "write_dac", "write_owner", "write_property", "control_access")


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for template in ctx.templates:
        acl = Acl.from_object(template)
        held: dict[str, list[str]] = {}
        for right in _ORDER:
            names = acl.grants(right, ctx.low_priv)
            if names:
                held[right] = names
        if not held:
            continue
        published = ctx.doc.has_ca_data() and bool(ctx.published_on(template))
        principals = sorted({name for names in held.values() for name in names})
        findings.append(
            Finding(
                id=RULE_ID,
                title=TITLE,
                severity=SEVERITY if published or not ctx.doc.has_ca_data() else "MEDIUM",
                confidence="confirmed" if published or not ctx.doc.has_ca_data() else "latent",
                asset_type="template",
                asset=str(template.get("name")),
                principal=principals[0],
                preconditions_unmet=[] if published or not ctx.doc.has_ca_data() else ["template is not published on any collected CA"],
                evidence=[
                    evidence("nTSecurityDescriptor", right, f"{right} held by {', '.join(held[right])}")
                    for right in held
                ]
                + [
                    evidence(
                        "published_on",
                        ctx.published_on(template) if ctx.doc.has_ca_data() else "unknown",
                    )
                ],
                recommendation="Remove write access from non-tier-0 principals on the template object and on the Certificate Templates container.",
                references=["research/esc4.md"],
            )
        )
    return findings
