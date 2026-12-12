"""Document model: the collector's JSON, loaded without strict validation.

Rules read through this layer so a missing optional key never raises. The
canonical shape is documented in SCHEMA.md; aliases keep hand-written and
certutil-derived dumps usable.
"""

from __future__ import annotations

import json
from typing import Any

from .acl import Acl, low_priv_principals
from .constants import as_int


class Document:
    def __init__(self, data: dict[str, Any]):
        if not isinstance(data, dict):
            raise ValueError("escaudit document must be a JSON object")
        self.data = data
        self.schema_version = str(data.get("schema_version", ""))
        self.domain = data.get("domain")
        self.forest = data.get("forest")
        self.collected_at = data.get("collected_at")
        self.templates: list[dict] = _objects(data.get("templates"))
        self.cas: list[dict] = _objects(data.get("cas"))
        self.enrollment_services: list[dict] = _objects(data.get("enrollment_services"))
        self.containers: list[dict] = _objects(data.get("containers"))
        self.oids: list[dict] = _objects(data.get("oid_objects"))
        self.kra: list[dict] = _objects(data.get("kra_objects"))
        self.ntauth: list[dict] = _objects(data.get("ntauth"))
        self.dc_config: dict = data.get("dc_config") or {}
        self.collection: dict = data.get("collection") or {}
        self.principal_overrides: list[str] = list(data.get("principal_overrides") or [])
        # Inferred principals are the default since 03/12/2026: a concrete
        # account named in an ACE is low privileged unless it is tier-0.
        # ``low_priv_inferred: false`` (or analyze --no-inferred-principals)
        # restores the old explicit-list-only behaviour.
        self.low_priv_inferred = bool(data.get("low_priv_inferred", True))
        self.low_priv = self._build_low_priv()
        self._publish_map = self._build_publish_map()

    # -- low-privileged principals ---------------------------------------
    def _acl_aces(self) -> list[dict]:
        aces: list[dict] = []
        for group in (
            self.templates,
            self.cas,
            self.containers,
            self.oids,
            self.kra,
            self.ntauth,
            self.enrollment_services,
        ):
            for entry in group:
                aces.extend(a for a in entry.get("aces") or [] if isinstance(a, dict))
        return aces

    def _build_low_priv(self) -> list[dict]:
        extras = list(self.data.get("low_priv_principals") or []) + self.principal_overrides
        return low_priv_principals(
            extras, infer_from=self._acl_aces() if self.low_priv_inferred else None
        )

    def set_low_priv_inference(self, enabled: bool) -> None:
        self.low_priv_inferred = bool(enabled)
        self.low_priv = self._build_low_priv()

    @classmethod
    def load(cls, path: str) -> "Document":
        with open(path, "r", encoding="utf-8") as handle:
            return cls(json.load(handle))

    # -- publishing -------------------------------------------------------
    def _build_publish_map(self) -> dict[str, list[str]]:
        mapping: dict[str, list[str]] = {}
        for ca in self.cas:
            for name in ca.get("certificate_templates") or []:
                mapping.setdefault(str(name).casefold(), []).append(ca.get("name"))
        return mapping

    def published_on(self, template: dict) -> list[str]:
        explicit = template.get("published_on")
        if isinstance(explicit, list) and explicit:
            return [str(x) for x in explicit]
        names = self._publish_map.get(str(template.get("name", "")).casefold(), [])
        return [n for n in names if n]

    def has_ca_data(self) -> bool:
        return bool(self.cas)

    # -- lookups ----------------------------------------------------------
    def ca(self, name: str) -> dict | None:
        for ca in self.cas:
            if str(ca.get("name", "")).casefold() == str(name).casefold():
                return ca
        return None

    def container(self, name: str) -> dict | None:
        for item in self.containers:
            if str(item.get("name", "")).casefold() == name.casefold():
                return item
        return None


def _objects(value: Any) -> list[dict]:
    if not value:
        return []
    if isinstance(value, dict):
        return [value]
    return [v for v in value if isinstance(v, dict)]


# --------------------------------------------------------------------------
# Attribute accessors shared by the rules
# --------------------------------------------------------------------------


def templates(doc: Document) -> list[dict]:
    return doc.templates


def name_flags(template: dict) -> int:
    return as_int(template.get("name_flags", template.get("msPKI-Certificate-Name-Flag")))


def enrollment_flags(template: dict) -> int:
    return as_int(
        template.get("enrollment_flags", template.get("msPKI-Enrollment-Flag"))
    )


def template_flags(template: dict) -> int:
    return as_int(template.get("flags"))


def private_key_flags(template: dict) -> int:
    return as_int(template.get("private_key_flags", template.get("msPKI-Private-Key-Flag")))


def ra_signature(template: dict) -> int:
    return as_int(template.get("ra_signature", template.get("msPKI-RA-Signature")))


def schema_version(template: dict) -> int:
    return as_int(
        template.get(
            "schema_version",
            template.get("msPKI-Template-Schema-Version", template.get("revision")),
        )
    )


def ekus(template: dict) -> set[str]:
    values: set[str] = set()
    for key in ("eku", "pKIExtendedKeyUsage"):
        for oid in template.get(key) or []:
            values.add(str(oid))
    for key in ("application_policies", "msPKI-Certificate-Application-Policy"):
        for oid in template.get(key) or []:
            values.add(str(oid))
    return {v for v in values if v}


def template_policy_oids(template: dict) -> set[str]:
    values = set()
    for key in ("certificate_policy", "msPKI-Certificate-Policy"):
        for oid in template.get(key) or []:
            values.add(str(oid))
    return values


def ra_application_policies(template: dict) -> set[str]:
    values = set()
    for key in ("ra_application_policies", "msPKI-RA-Application-Policies"):
        for oid in template.get(key) or []:
            values.add(str(oid))
    return values


def critical_extensions(template: dict) -> set[str]:
    values = set()
    for key in ("critical_extensions", "pKICriticalExtensions"):
        for oid in template.get(key) or []:
            values.add(str(oid))
    return values


def has_ca_basic_constraint(template: dict) -> bool:
    """True when the basic constraints extension is present and CA-capable."""
    exts = critical_extensions(template)
    if "2.5.29.19" not in exts:
        return False
    # The template cannot express cA as a scalar in AD; a template that lists
    # basic constraints as critical is CA-capable by CA policy when combined
    # with an empty EKU, which is exactly the SubCA shape.
    return True


def acl_of(obj: dict) -> Acl:
    return Acl.from_object(obj)


def ca_config(ca: dict) -> dict:
    return ca.get("config") or {}


def cfg(ca: dict, *keys: str, default: Any = None) -> Any:
    """Read a CA config value by any of several accepted key spellings."""
    config = ca_config(ca)
    for key in keys:
        if key in config and config[key] is not None:
            return config[key]
    return default


def cfg_int(ca: dict, *keys: str, default: int = 0) -> int:
    return as_int(cfg(ca, *keys), default)


def cfg_list(ca: dict, *keys: str) -> list[str]:
    value = cfg(ca, *keys)
    if value is None:
        return []
    if isinstance(value, str):
        return [part for part in (p.strip() for p in value.split(",")) if part]
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return [str(value)]
