"""ESC10: DC certificate mapping falls back to weak name matching.

The decisive control is ``StrongCertificateBindingEnforcement`` (SCBE, under
``HKLM\\SYSTEM\\CurrentControlSet\\Services\\Kdc``); ``CertificateMappingMethods``
(CMM, under ``...\\Control\\SecurityProviders\\Schannel``) is secondary context.

Lab basis (results/esc10.md, wave 3 block 5, 02-03/12/2026). The 2x2 run on
20348.707 with a UPN-only certificate (``DC01$@lab.local``, no SID extension)
and an LDAPS bind as ``DC01$``:

    SCBE 2, CMM 0x4   -> FAIL ("Server did not return an identity")
    SCBE 2, CMM 0x18  -> FAIL
    SCBE 0, CMM 0x4   -> authenticated as u:LAB\\DC01$
    SCBE absent, 0x4  -> authenticated as u:LAB\\DC01$
    SCBE absent, 0x18 -> authenticated as u:LAB\\DC01$

So SCBE decided the outcome with and without 0x4, which makes CMM 0x4
neither necessary nor sufficient for the Schannel case. The scope of that
matrix is a UPN-only certificate with no SID extension; a strong mapping or a
SID extension changes the path and is covered by ESC14/ESC9. The same block
showed 20348.587 does not read SCBE at all ("the value means nothing until you
know the DC build"), which is why an explicit 0 is reported with a build
caveat rather than as a guaranteed bypass.

Severity by combination:

    SCBE 0 (disabled)                    HIGH    weak name mappings authenticate
    SCBE 1 (compatibility)               HIGH    same behaviour as the lab
    SCBE absent / not configured         HIGH    latent: build default decides
    SCBE not collected, CMM present      MEDIUM  latent: cannot judge the gate
    SCBE 2 + CMM & 0x4                   LOW     latent: the 0x4 bit alone is inert
    SCBE 2 without 0x4                   no finding

When there is no ``dc_config`` at all the rule stays unassessable: the two
values live on the DC, not on the CA or in LDAP, and inventing a finding from
nothing would be worse than saying so.
"""

from __future__ import annotations

from ..constants import as_int
from .base import Context, Finding, evidence

RULE_ID = "ESC10"
TITLE = "Domain controller certificate mapping falls back to weak name matching"
SEVERITY = "HIGH"

# Registry values that mean "the key is not present". The lab records the
# absent state literally, so the collector may write a word instead of a DWORD.
_ABSENT_WORDS = {"absent", "missing", "not present", "not configured", "default", "none"}

_SCBE_NOTES = {
    0: "Disabled mode; the KDC accepts name-only mappings",
    1: "Compatibility mode; weak mappings are logged and accepted",
    2: "Full enforcement; weak mappings are refused",
}


def _scbe_mode(raw: object):
    """Return 0/1/2, the string ``"absent"``, or ``None`` when not collected."""
    if raw is None or raw == "":
        return None
    if isinstance(raw, str) and raw.strip().casefold() in _ABSENT_WORDS:
        return "absent"
    value = as_int(raw, default=-1)
    return None if value < 0 else value


def _cmm_mask(raw: object):
    if raw is None or raw == "":
        return None
    if isinstance(raw, str) and raw.strip().casefold() in _ABSENT_WORDS:
        return None
    value = as_int(raw, default=-1)
    return None if value < 0 else value


def _scbe_evidence(scbe: object, raw: object) -> dict:
    if scbe is None:
        return evidence(
            "StrongCertificateBindingEnforcement",
            "not collected",
            "the DC registry key was not read; the binding mode is unknown",
        )
    if scbe == "absent":
        return evidence(
            "StrongCertificateBindingEnforcement",
            "absent",
            "key not configured; the effective mode is the build default",
        )
    note = _SCBE_NOTES.get(scbe, "value outside the documented 0/1/2 set")
    return evidence("StrongCertificateBindingEnforcement", raw, note)


def _cmm_evidence(cmm: object, raw: object) -> dict:
    if cmm is None:
        return evidence(
            "CertificateMappingMethods",
            "not collected",
            "secondary context only; the lab showed 0x4 is neither necessary nor sufficient",
        )
    bits = [name for bit, name in ((0x1, "0x1 (S4U2Self)"), (0x2, "0x2 (S4U2Self explicit)"),
                                   (0x4, "0x4 (UPN SAN)"), (0x8, "0x8 (subject/issuer)"),
                                   (0x10, "0x10 (certificate)"), (0x20, "0x20 (SAN)"),
                                   (0x40, "0x40 (SAN UPN)")) if cmm & bit]
    detail = ", ".join(bits) or "no known bit set"
    if cmm & 0x4:
        detail += "; 0x18 without 0x4 mapped identically in the lab"
    return evidence("CertificateMappingMethods", raw, detail)


def _finding(dc: str, title: str, severity: str, confidence: str, evidence_items: list[dict],
             preconditions: list[str], recommendation: str) -> Finding:
    return Finding(
        id=RULE_ID,
        title=title,
        severity=severity,
        confidence=confidence,
        asset_type="dc",
        asset=dc,
        evidence=evidence_items,
        preconditions_unmet=preconditions,
        recommendation=recommendation,
        references=["research/esc10.md", "results/esc10.md"],
    )


def evaluate(ctx: Context) -> list[Finding]:
    config = ctx.dc_config or {}
    if not config:
        ctx.note_unassessable(
            RULE_ID,
            "StrongCertificateBindingEnforcement and CertificateMappingMethods live on domain controllers, "
            "not on the CA or in LDAP; collect the DC registry into dc_config",
        )
        return []

    dc = str(config.get("dc") or config.get("name") or "domain controller")
    scbe_raw = config.get("strong_certificate_binding_enforcement")
    cmm_raw = config.get("certificate_mapping_methods")
    scbe = _scbe_mode(scbe_raw)
    cmm = _cmm_mask(cmm_raw)

    scbe_item = _scbe_evidence(scbe, scbe_raw)
    cmm_item = _cmm_evidence(cmm, cmm_raw)
    findings: list[Finding] = []

    if scbe == 0:
        findings.append(
            _finding(
                dc,
                "StrongCertificateBindingEnforcement=0 disables strong certificate binding",
                SEVERITY,
                "confirmed",
                [scbe_item, cmm_item],
                [],
                "Set StrongCertificateBindingEnforcement to 2. Disabled mode was removed on 11/04/2023, "
                "so a DC that still accepts certificates at 0 will not honour the value after that update.",
            )
        )
    elif scbe == 1:
        findings.append(
            _finding(
                dc,
                "StrongCertificateBindingEnforcement=1 (compatibility) accepts weak certificate mappings",
                SEVERITY,
                "confirmed",
                [scbe_item, cmm_item],
                [],
                "Set StrongCertificateBindingEnforcement to 2. Compatibility mode is accepted by the KDC "
                "and is the state the lab authenticated from on 20348.707.",
            )
        )
    elif scbe == "absent":
        findings.append(
            _finding(
                dc,
                "StrongCertificateBindingEnforcement is not configured; the build default decides",
                SEVERITY,
                "latent",
                [scbe_item, cmm_item],
                [
                    "the registry value is absent, so the effective mode comes from the DC build: "
                    "the lab measured absent as compatibility on 20348.707, while builds with the "
                    "11/02/2025 or later update default to enforcement"
                ],
                "Set StrongCertificateBindingEnforcement to 2 explicitly; an absent value is a build-dependent "
                "default, not a decision.",
            )
        )
    elif scbe is None:
        findings.append(
            _finding(
                dc,
                "StrongCertificateBindingEnforcement was not collected; weak mapping exposure is unknown",
                "MEDIUM",
                "latent",
                [scbe_item, cmm_item],
                [
                    "the DC registry key StrongCertificateBindingEnforcement was not collected, "
                    "so the gate that decides every ESC10 case cannot be evaluated"
                ],
                "Collect HKLM\\SYSTEM\\CurrentControlSet\\Services\\Kdc\\StrongCertificateBindingEnforcement "
                "from every DC and set it to 2 where it is not.",
            )
        )
    elif cmm is not None and cmm & 0x4:
        # SCBE 2 (or higher, read as enforced): report the leftover bit as
        # context, not as the cause. The lab measured this exact combination.
        findings.append(
            _finding(
                dc,
                "CertificateMappingMethods keeps the UPN (0x4) mapping bit, but full enforcement blocks it",
                "LOW",
                "latent",
                [scbe_item, cmm_item],
                [
                    "StrongCertificateBindingEnforcement=2 refused the UPN-only bind with CMM 0x4 and "
                    "with 0x18 in the lab, so the 0x4 bit alone does not restore the mapping"
                ],
                "Reset CertificateMappingMethods to 0x18; 0x4 was never the control that mattered on this "
                "build, and SCBE=2 is the value that holds.",
            )
        )
    return findings
