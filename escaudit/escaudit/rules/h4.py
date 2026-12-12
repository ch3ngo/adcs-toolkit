"""H4: the certfile request attribute lets the CA write to a UNC path."""

from __future__ import annotations

from ..model import cfg
from .base import Context, Finding, evidence

RULE_ID = "H4"
TITLE = "CA accepts the certfile request attribute"
SEVERITY = "HIGH"


def _truthy(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value).strip().casefold() in ("true", "1", "yes", "enabled")


def evaluate(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for ca in ctx.cas:
        value = cfg(
            ca,
            "accept_request_attributes_cert_path",
            "Config_CA_Accept_Request_Attributes_CertPath",
        )
        if value is None or not _truthy(value):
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
                    evidence(
                        "Config_CA_Accept_Request_Attributes_CertPath",
                        value,
                        "CertSvc publishes the issued certificate to a requester-chosen UNC path",
                    ),
                ],
                preconditions_unmet=["an SMB listener reachable from the CA is needed to observe the write and the service-account authentication"],
                recommendation="Set Config_CA_Accept_Request_Attributes_CertPath to false and block outbound SMB from the CA host.",
                references=["research/new-attack-surface.md H4"],
            )
        )
    return findings
