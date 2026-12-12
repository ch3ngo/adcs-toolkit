"""H12: write access to the KRA container, or archived keys reachable."""

from __future__ import annotations

from ..acl import Acl
from ..model import private_key_flags
from .base import Context, Finding, evidence

RULE_ID = "H12"
TITLE = "Key recovery container or archived keys are reachable from a low-privileged principal"
SEVERITY = "HIGH"


def evaluate(ctx: Context) -> list[Finding]:
    kra_objects = [
        c
        for c in ctx.containers
        if str(c.get("name", "")).casefold() == "kra" and Context.is_container_entry(c)
    ]
    kra_objects.extend(ctx.kra)
    archival = [
        str(t.get("name"))
        for t in ctx.templates
        if private_key_flags(t) & 0x00000001
    ]

    findings: list[Finding] = []
    for container in kra_objects:
        acl = Acl.from_object(container)
        holders = acl.any_grant(("write_property", "create_child", "generic_all", "write_dac"), ctx.low_priv)
        if not holders:
            continue
        findings.append(
            Finding(
                id=RULE_ID,
                title=TITLE,
                severity=SEVERITY,
                confidence="confirmed",
                asset_type="container",
                asset=str(container.get("name") or "KRA"),
                principal=holders[0],
                evidence=[
                    evidence("nTSecurityDescriptor", holders, "can add a rogue KRA certificate to the container"),
                    evidence("archive_enabled_templates", archival or "(none found)", "templates that archive private keys"),
                ],
                preconditions_unmet=[
                    "whether newly archived keys are wrapped to the rogue KRA certificate was not tested",
                ],
                recommendation="Restrict write access on CN=KRA to tier 0 and review the Key Recovery Agent template ACL.",
                references=["research/new-attack-surface.md H12"],
            )
        )
    return findings
