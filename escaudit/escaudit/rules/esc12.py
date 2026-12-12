"""ESC12: CA key on a caller-unaware KSP (YubiHSM pattern)."""

from __future__ import annotations

from ..model import cfg
from .base import Context, Finding, evidence

RULE_ID = "ESC12"
TITLE = "CA private key is held by a KSP that does not check the caller"
SEVERITY = "HIGH"


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    unknown = True
    for ca in ctx.cas:
        provider = cfg(ca, "key_provider", "csp", "CSP")
        if provider is None:
            continue
        unknown = False
        text = str(provider)
        if "yubihsm" not in text.casefold():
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
                    evidence("key_provider", text, "YubiHSM Key Storage Provider: any local user can bind and use the CA key"),
                    evidence(
                        "HKLM\\SOFTWARE\\Yubico\\YubiHSM\\AuthKeysetPassword",
                        "cleartext" if cfg(ca, "yubihsm_authkey_cleartext") else "not collected",
                        "the KSP auth key is stored in plain text in the registry",
                    ),
                ],
                preconditions_unmet=[]
                if cfg(ca, "local_logon_principals")
                else ["which principals can log on locally to the CA host was not collected"],
                recommendation="Move the CA key to a caller-aware HSM/KSP, or treat local logon on the CA as domain-admin equivalent.",
                references=["research/esc12.md"],
            )
        )
    if unknown:
        ctx.note_unassessable(
            RULE_ID,
            "CA key provider (CA\\CSP) not collected; needs the CA host or a certutil -getreg CA dump",
        )
    return findings
