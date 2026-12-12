"""H10: DisableExtensionList present but not honoured, or shadowed."""

from __future__ import annotations

from ..constants import EDITF_DISABLEEXTENSIONLIST, EDIT_FLAGS, OID_NTDS_CA_SECURITY_EXT, decode_mask
from ..model import cfg_int, cfg_list
from .base import Context, Finding, evidence

RULE_ID = "H10"
TITLE = "Hardening is cosmetic: extension list present but the on-switch is off or shadowed"
SEVERITY = "HIGH"


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for ca in ctx.cas:
        flags = cfg_int(ca, "edit_flags", "EditFlags", default=-1)
        policy = cfg_list(ca, "disable_extension_list_policy", "DisableExtensionList")
        module = cfg_list(ca, "disable_extension_list_module")
        policy_has = OID_NTDS_CA_SECURITY_EXT in policy
        module_has = OID_NTDS_CA_SECURITY_EXT in module
        if not (policy_has or module_has):
            continue
        if flags < 0:
            ctx.note_unassessable(RULE_ID, f"EditFlags not collected for CA {ca.get('name')}")
            continue

        reasons: list[str] = []
        if not flags & EDITF_DISABLEEXTENSIONLIST:
            reasons.append("EditFlags bit 0x4 (EDITF_DISABLEEXTENSIONLIST) is clear, so the list is not processed")
        if policy_has != module_has:
            where = "policy" if policy_has else "module"
            reasons.append(f"the OID is present only in the {where}-level list; the other location is clean")
        if not reasons:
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
                    evidence("DisableExtensionList (policy)", policy or "(empty)", "policy-level list"),
                    evidence("DisableExtensionList (module)", module or "(empty)", "PolicyModules\\...\\DisableExtensionList"),
                    *[evidence("effective_state", reason) for reason in reasons],
                ],
                preconditions_unmet=[],
                recommendation="Read both list locations and the EditFlags bit together; a CA is only hardened when the OID is in both lists and 0x4 is set.",
                references=["research/new-attack-surface.md H10", "research/esc16.md"],
            )
        )
    return findings
