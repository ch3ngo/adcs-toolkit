"""ESC5: control of a PKI container or object under Public Key Services."""

from __future__ import annotations

from ..acl import Acl
from .base import Context, Finding, evidence

RULE_ID = "ESC5"
TITLE = "PKI container or trust object is writable by a low-privileged principal"
SEVERITY = "HIGH"

# container name -> (rights that matter, severity)
_TARGETS = {
    "certificate templates": (("create_child", "write_property", "generic_all", "write_dac", "write_owner"), "HIGH"),
    "ntauthcertificates": (("write_property", "create_child", "generic_all", "write_dac", "write_owner"), "CRITICAL"),
    "oid": (("create_child", "write_property", "generic_all", "write_dac", "write_owner"), "HIGH"),
    "kra": (("write_property", "create_child", "generic_all", "write_dac", "write_owner"), "HIGH"),
    "enrollment services": (("write_property", "create_child", "generic_all", "write_dac", "write_owner"), "HIGH"),
    "certification authorities": (("write_property", "create_child", "generic_all", "write_dac", "write_owner"), "CRITICAL"),
    "aia": (("write_property", "create_child", "generic_all", "write_dac", "write_owner"), "MEDIUM"),
    "cdp": (("write_property", "create_child", "generic_all", "write_dac", "write_owner"), "MEDIUM"),
}


def evaluate(ctx: Context) -> list[Finding]:
    candidates: list[dict] = []
    candidates.extend(ctx.containers)
    candidates.extend(ctx.ntauth)
    candidates.extend(ctx.kra)
    candidates.extend(ctx.enrollment_services)

    findings: list[Finding] = []
    seen: set[str] = set()
    for obj in candidates:
        name = str(obj.get("name") or obj.get("container") or "")
        key = name.casefold()
        if not key or key in seen:
            continue
        if not Context.is_container_entry(obj):
            continue
        rights, severity = _TARGETS.get(key, ((), "HIGH"))
        if not rights:
            continue
        acl = Acl.from_object(obj)
        held: dict[str, list[str]] = {}
        for right in rights:
            names = acl.grants(right, ctx.low_priv)
            if names:
                held[right] = names
        if not held:
            continue
        seen.add(key)
        principals = sorted({n for names in held.values() for n in names})
        findings.append(
            Finding(
                id=RULE_ID,
                title=TITLE,
                severity=severity,
                confidence="confirmed",
                asset_type="container",
                asset=name,
                principal=principals[0],
                evidence=[
                    evidence("nTSecurityDescriptor", right, f"{right} held by {', '.join(held[right])}")
                    for right in held
                ],
                recommendation="Reduce write access on Public Key Services objects to tier 0 and remove inherited permissive ACEs from the forest root.",
                references=["research/esc5.md"],
            )
        )
    return findings
