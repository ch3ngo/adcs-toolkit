"""H1: template flags carry CT_FLAG_IS_CA or CT_FLAG_IS_CROSS_CA."""

from __future__ import annotations

from ..constants import TEMPLATE_FLAGS, decode_mask
from ..model import template_flags
from .base import Context, Finding, evidence

RULE_ID = "H1"
TITLE = "Template is marked as a CA or cross-CA certificate source"
SEVERITY = "CRITICAL"


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for template in ctx.templates:
        flags = template_flags(template)
        if not flags & (0x00000080 | 0x00000800):
            continue
        is_ca = bool(flags & 0x00000080)
        principals = ctx.enroll_principals(template)
        writers = ctx.dangerous_template_principals(template)
        if not principals:
            # Stock CA, SubCA and CrossCA legitimately carry these bits: no
            # non-admin can enroll in them, so the bit is not reachable. Live
            # run 03/12/2026 reported all three as CRITICAL/HIGH findings.
            # A template only becomes an H1 finding when a low-privileged
            # principal can enroll in it (ESC4-writable templates are covered
            # by ESC4, which is where the write path belongs).
            continue
        preconditions: list[str] = []
        if not writers:
            preconditions.append("no low-privileged write access on flags was found; exploitation needs a flag write or a template that already carries the bit")
        if ctx.doc.has_ca_data() and not ctx.published_on(template):
            preconditions.append("template is not published on any collected CA")
        findings.append(
            Finding(
                id=RULE_ID,
                title=TITLE,
                severity="CRITICAL" if is_ca else "HIGH",
                confidence="confirmed",
                asset_type="template",
                asset=str(template.get("name")),
                principal=(principals or writers or [None])[0],
                preconditions_unmet=preconditions,
                evidence=[
                    evidence(
                        "flags",
                        flags,
                        ", ".join(decode_mask(flags, TEMPLATE_FLAGS)),
                    ),
                    evidence(
                        "write_access",
                        writers or "none found",
                        "principals that can set the bit (ESC4)",
                    ),
                    evidence("nTSecurityDescriptor", principals or "none", "Enroll granted to low-privileged principal(s)"),
                ],
                recommendation="Clear CT_FLAG_IS_CA (0x80) and CT_FLAG_IS_CROSS_CA (0x800) from every template; alert on 5136 changes to flags.",
                references=["research/new-attack-surface.md H1"],
            )
        )
    return findings
