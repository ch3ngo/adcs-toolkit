"""ESC16: the CA suppresses the SID security extension for every template."""

from __future__ import annotations

from ..constants import (
    EDITF_DISABLEEXTENSIONLIST,
    OID_NTDS_CA_SECURITY_EXT,
    decode_mask,
    EDIT_FLAGS,
)
from ..model import cfg_int, cfg_list
from .base import Context, Finding, evidence

RULE_ID = "ESC16"
TITLE = "CA-wide suppression of the SID security extension is effective"
SEVERITY = "HIGH"


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for ca in ctx.cas:
        flags = cfg_int(ca, "edit_flags", "EditFlags", default=-1)
        lists = {
            "policy": cfg_list(ca, "disable_extension_list_policy", "DisableExtensionList"),
            "module": cfg_list(ca, "disable_extension_list_module"),
        }
        present = [where for where, values in lists.items() if OID_NTDS_CA_SECURITY_EXT in values]
        if not present or flags < 0:
            continue
        if not flags & EDITF_DISABLEEXTENSIONLIST:
            continue  # list present but not honoured: that is H10, not ESC16
        findings.append(
            Finding(
                id=RULE_ID,
                title=TITLE,
                severity=SEVERITY,
                confidence="confirmed",
                asset_type="ca",
                asset=str(ca.get("name")),
                evidence=[
                    evidence("DisableExtensionList", OID_NTDS_CA_SECURITY_EXT, f"present in: {', '.join(present)}"),
                    evidence("EditFlags", flags, ", ".join(decode_mask(flags, EDIT_FLAGS))),
                ],
                preconditions_unmet=[]
                if ctx.dc_config
                else ["DC mapping state not collected: exploitation also needs a permissive KDC/Schannel mapping"],
                recommendation="Remove 1.3.6.1.4.1.311.25.2 from every DisableExtensionList and restart CertSvc.",
                references=["research/esc16.md", "research/new-attack-surface.md H10"],
            )
        )
    return findings
