"""ESC8: Web Enrollment reachable without EPA (needs IIS facts)."""

from __future__ import annotations

from .base import Context, Finding, evidence

RULE_ID = "ESC8"
TITLE = "Web Enrollment accepts relayable authentication"
SEVERITY = "HIGH"


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    any_fact = False
    for ca in ctx.cas:
        facts = ca.get("web_enrollment") or {}
        if not facts:
            continue
        any_fact = True
        if not facts.get("present"):
            continue
        if str(facts.get("epa", "off")).lower() == "required":
            continue
        if facts.get("ntlm") is False and str(facts.get("kerberos_relay_surface", "")).lower() != "open":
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
                    evidence("web_enrollment.present", True, "certsrv is installed"),
                    evidence("web_enrollment.epa", facts.get("epa", "off"), "EPA is not Required"),
                    evidence("web_enrollment.ntlm", facts.get("ntlm"), "NTLM accepted by the IIS site"),
                ],
                preconditions_unmet=["coercion primitive against a template-enrolled victim not tested"],
                recommendation="Set Extended Protection to Required on /certsrv, or remove Web Enrollment.",
                references=["research/esc8.md"],
            )
        )
    if not any_fact:
        ctx.note_unassessable(
            RULE_ID,
            "web enrollment presence and EPA state are IIS facts, not LDAP facts; supply ca.web_enrollment from the CA host",
        )
    return findings
