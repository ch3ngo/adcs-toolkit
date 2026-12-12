"""ESC11: ICPR accepts relay because packet privacy is not enforced."""

from __future__ import annotations

from ..constants import (
    IF_ENFORCEENCRYPTICERTREQUEST,
    IF_NORPCICERTREQUEST,
    decode_mask,
    INTERFACE_FLAGS,
)
from ..model import cfg_int
from .base import Context, Finding, evidence

RULE_ID = "ESC11"
TITLE = "CA RPC enrollment interface does not require packet privacy"
SEVERITY = "HIGH"


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    unknown = True
    for ca in ctx.cas:
        flags = cfg_int(ca, "interface_flags", "InterfaceFlags", default=-1)
        if flags < 0:
            continue
        unknown = False
        if flags & IF_NORPCICERTREQUEST:
            continue  # interface disabled outright
        if flags & IF_ENFORCEENCRYPTICERTREQUEST:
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
                    evidence("InterfaceFlags", flags, ", ".join(decode_mask(flags, INTERFACE_FLAGS))),
                    evidence(
                        "IF_ENFORCEENCRYPTICERTREQUEST",
                        hex(IF_ENFORCEENCRYPTICERTREQUEST),
                        "clear: a relayed NTLM context can call CertServerRequest",
                    ),
                ],
                preconditions_unmet=["coercion primitive against a template-enrolled victim not tested"],
                recommendation="Set InterfaceFlags back to include IF_ENFORCEENCRYPTICERTREQUEST (0x200) and restart CertSvc.",
                references=["research/esc11.md"],
            )
        )
    if unknown:
        ctx.note_unassessable(RULE_ID, "InterfaceFlags not collected for any CA")
    return findings
