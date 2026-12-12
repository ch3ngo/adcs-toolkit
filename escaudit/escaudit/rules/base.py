"""Shared rule plumbing: findings, context, and small predicate helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from ..acl import Acl
from ..constants import CLIENT_AUTH_EKUS, SERVER_AUTH_EKUS
from ..model import (
    Document,
    acl_of,
    ekus,
    enrollment_flags,
    name_flags,
    ra_application_policies,
    ra_signature,
    schema_version,
    template_flags,
)

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    confidence: str  # confirmed | latent
    asset_type: str
    asset: str
    evidence: list[dict] = field(default_factory=list)
    principal: str | None = None
    preconditions_unmet: list[str] = field(default_factory=list)
    recommendation: str = ""
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "asset_type": self.asset_type,
            "asset": self.asset,
            "principal": self.principal,
            "evidence": self.evidence,
            "preconditions_unmet": self.preconditions_unmet,
            "recommendation": self.recommendation,
            "references": self.references,
        }


def evidence(attribute: str, value: object, description: str = "") -> dict:
    item = {"attribute": attribute, "value": _render(value)}
    if description:
        item["description"] = description
    return item


def _render(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return f"0x{value:08x} ({value})"
    if isinstance(value, (list, tuple, set)):
        return ", ".join(_render(v) for v in value) if value else "(none)"
    return str(value)


class Context:
    """Everything a rule may read, plus the unassessable sink."""

    def __init__(self, doc: Document):
        self.doc = doc
        self.templates = doc.templates
        self.cas = doc.cas
        self.enrollment_services = doc.enrollment_services
        self.containers = doc.containers
        self.oids = doc.oids
        self.kra = doc.kra
        self.ntauth = doc.ntauth
        self.dc_config = doc.dc_config
        self.collection = doc.collection
        self.low_priv = doc.low_priv
        self.unassessable: list[dict] = []

    def note_unassessable(self, rule_id: str, reason: str) -> None:
        self.unassessable.append({"id": rule_id, "reason": reason})

    # -- template helpers -------------------------------------------------
    def published_on(self, template: dict) -> list[str]:
        return self.doc.published_on(template)

    def is_published(self, template: dict) -> bool:
        if not self.doc.has_ca_data():
            return True  # unknown, keep the rule fireable and say so
        return bool(self.published_on(template))

    def enroll_principals(self, template: dict) -> list[str]:
        acl = Acl.from_object(template)
        return acl.any_grant(("enroll",), self.low_priv)

    def dangerous_template_principals(self, template: dict) -> list[str]:
        acl = Acl.from_object(template)
        return acl.any_grant(
            ("generic_all", "write_dac", "write_owner", "write_property", "control_access"),
            self.low_priv,
        )

    def container_holders(self, container: dict, rights: Iterable[str]) -> list[str]:
        return acl_of(container).any_grant(rights, self.low_priv)

    @staticmethod
    def is_container_entry(obj: dict) -> bool:
        """True when the record is the labelled container, not a child object.

        The LDAP container collection is a subtree search, so a template or a
        KRA certificate also arrives under the container label. A child's DN
        starts with its own CN; the container's DN starts with the label.
        """
        name = str(obj.get("name") or obj.get("container") or "").strip().casefold()
        dn = str(obj.get("dn") or "").strip()
        if not dn or not name:
            return True
        first = dn.split(",", 1)[0].strip()
        if not first.upper().startswith("CN="):
            return True
        return first[3:].strip().casefold() == name


# --------------------------------------------------------------------------
# Predicates used by more than one rule
# --------------------------------------------------------------------------


def auth_eku(template: dict) -> str | None:
    """Return the authenticating EKU, ``"NO_EKU"`` for the any-purpose shape,
    or ``None`` when the template cannot authenticate."""
    values = ekus(template)
    if not values:
        return "NO_EKU"
    hits = sorted(values & CLIENT_AUTH_EKUS)
    return hits[0] if hits else None


def server_auth_eku(template: dict) -> str | None:
    values = ekus(template)
    if not values:
        return "NO_EKU"
    hits = sorted(values & SERVER_AUTH_EKUS)
    return hits[0] if hits else None


def no_approval(template: dict) -> bool:
    return not (enrollment_flags(template) & 0x00000002)


def no_ra_signature(template: dict) -> bool:
    return ra_signature(template) == 0


def supplies_subject(template: dict) -> bool:
    return bool(name_flags(template) & 0x00000001)


def is_schema_v1(template: dict) -> bool:
    return schema_version(template) == 1


def agent_eku(template: dict) -> bool:
    """Certificate Request Agent EKU in the template's effective EKU set."""
    return "1.3.6.1.4.1.311.20.2.1" in ekus(template)


def accepts_agent_target(template: dict) -> bool:
    """Target template shape for ESC3 (schema v1 or a v2+ RA policy)."""
    from ..constants import OID_CERT_REQUEST_AGENT

    if is_schema_v1(template):
        return True
    return ra_signature(template) >= 1 and OID_CERT_REQUEST_AGENT in ra_application_policies(template)


def flags_summary(template: dict) -> list[dict]:
    from ..constants import (
        NAME_FLAGS,
        ENROLLMENT_FLAGS,
        TEMPLATE_FLAGS,
        decode_mask,
    )

    return [
        evidence(
            "flags",
            template_flags(template),
            ", ".join(decode_mask(template_flags(template), TEMPLATE_FLAGS)) or "no known bit set",
        ),
        evidence(
            "msPKI-Enrollment-Flag",
            enrollment_flags(template),
            ", ".join(decode_mask(enrollment_flags(template), ENROLLMENT_FLAGS)) or "no known bit set",
        ),
        evidence(
            "msPKI-Certificate-Name-Flag",
            name_flags(template),
            ", ".join(decode_mask(name_flags(template), NAME_FLAGS)) or "no known bit set",
        ),
    ]
