"""H11: the registry and AD copies of the CA security descriptor differ."""

from __future__ import annotations

from ..acl import parse_sddl
from ..model import cfg
from .base import Context, Finding, evidence

RULE_ID = "H11"
TITLE = "CA security descriptor differs between the registry and AD"
SEVERITY = "MEDIUM"


def _signature(sddl: str) -> list[tuple]:
    return sorted(
        (ace["type"], ace.get("trustee_sid") or "", int(ace.get("mask") or 0), ace.get("object_type") or "")
        for ace in parse_sddl(sddl)
    )


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    compared = 0
    for ca in ctx.cas:
        registry = cfg(ca, "security", "Security")
        ad = ca.get("security_descriptor")
        if not registry or not ad:
            continue
        compared += 1
        registry_sig = _signature(str(registry))
        ad_sig = _signature(str(ad))
        if registry_sig == ad_sig:
            continue
        only_registry = [ace for ace in registry_sig if ace not in ad_sig]
        only_ad = [ace for ace in ad_sig if ace not in registry_sig]
        findings.append(
            Finding(
                id=RULE_ID,
                title=TITLE,
                severity=SEVERITY,
                confidence="confirmed",
                asset_type="ca",
                asset=str(ca.get("name")),
                evidence=[
                    evidence("CA\\Security (registry)", f"{len(registry_sig)} ACE(s)", "authoritative for enforcement"),
                    evidence("nTSecurityDescriptor (AD)", f"{len(ad_sig)} ACE(s)", "what every scanner reads"),
                    evidence("ace_only_in_registry", str(only_registry[:5]), "rights invisible to AD-based tooling"),
                    evidence("ace_only_in_ad", str(only_ad[:5]), "stale AD rights, or the reverse divergence"),
                ],
                preconditions_unmet=["which copy the policy module enforces for each right was not tested"],
                recommendation="Treat the registry copy as authoritative, diff it on a schedule, and re-apply AD rights from the registry (or the reverse) after every CA change.",
                references=["research/new-attack-surface.md H11", "research/esc7.md"],
            )
        )
    if not compared and ctx.cas:
        ctx.note_unassessable(
            RULE_ID,
            "both CA\\Security and the AD security descriptor are required; one of them was not collected",
        )
    return findings
