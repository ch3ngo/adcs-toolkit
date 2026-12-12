"""Tolerant reader for ``certipy find -json`` output.

The shape of the Certipy JSON has changed across 4.x and 5.x (numeric keys
versus template names, different permission nesting), so nothing here depends
on one layout: templates are found by key name, and enrollment principals are
collected from every key that mentions enrollment.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Iterable


def _norm(value: Any) -> str:
    return "".join(ch for ch in str(value).lower() if ch.isalnum())


def _walk(obj: Any) -> Iterable[dict[str, Any]]:
    if isinstance(obj, dict):
        yield obj
        for value in obj.values():
            yield from _walk(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from _walk(item)


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"true", "yes", "1", "enabled"}
    return bool(value)


def _strings(value: Any) -> list[str]:
    out: list[str] = []
    if isinstance(value, str):
        if value.strip():
            out.append(value.strip())
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            out.extend(_strings(item))
    elif isinstance(value, dict):
        for item in value.values():
            out.extend(_strings(item))
    return out


@dataclass
class Template:
    name: str
    enrollee_supplies_subject: bool = False
    client_auth: bool = False
    enabled: bool = True
    published: bool | None = None
    enroll_principals: list[str] = field(default_factory=list)
    requires_manager_approval: bool = False
    authorized_signatures: int = 0
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def esc1(self) -> bool:
        """Enrollee supplies subject plus client authentication (H16 rule a)."""
        return self.enrollee_supplies_subject and self.client_auth and self.enabled


@dataclass
class CertipyData:
    templates: dict[str, Template] = field(default_factory=dict)
    ca_name: str | None = None
    ca_dns: str | None = None

    @property
    def domain(self) -> str | None:
        if self.ca_dns and "." in self.ca_dns:
            return self.ca_dns.split(".", 1)[1]
        return None


def _parse_template(obj: dict[str, Any]) -> Template:
    lower = {str(k).lower(): v for k, v in obj.items()}

    name = ""
    for key in ("template name", "name", "displayname"):
        if key in lower and isinstance(lower[key], str) and lower[key].strip():
            name = lower[key].strip()
            break

    principals: list[str] = []

    def collect(node: Any, key_hint: str = "") -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                key_l = str(key).lower()
                if "enroll" in key_l:
                    # The value itself may be a list of names, or a dict of
                    # Users/Groups, so take only the leaves.
                    principals.extend(_strings(value))
                else:
                    collect(value, key_l)
        elif isinstance(node, list):
            for item in node:
                collect(item, key_hint)

    if "permissions" in lower:
        collect(lower["permissions"])
    for key, value in lower.items():
        if "enroll" in str(key) and key != "permissions":
            principals.extend(_strings(value))

    signatures = 0
    for key in ("authorized signatures", "authorizedsignatures"):
        if key in lower:
            try:
                signatures = int(lower[key])
            except (TypeError, ValueError):
                signatures = 0

    return Template(
        name=name,
        enrollee_supplies_subject=_truthy(
            lower.get("enrollee supplies subject", lower.get("enrolleesuppliessubject", False))
        ),
        client_auth=_truthy(lower.get("client authentication", lower.get("clientauthentication", False))),
        enabled=_truthy(lower.get("enabled", True)),
        published=lower.get("published") if "published" in lower else None,
        enroll_principals=sorted(set(principals), key=str.lower),
        requires_manager_approval=_truthy(
            lower.get("requires manager approval", lower.get("requiresmanagerapproval", False))
        ),
        authorized_signatures=signatures,
        raw=obj,
    )


def _find_block(doc: Any, wanted: str) -> Any:
    target = _norm(wanted)
    for node in _walk(doc):
        for key, value in node.items():
            if _norm(key) == target:
                return value
    return None


def load_certipy(path: str) -> CertipyData:
    """Load a Certipy JSON dump and index templates by lower-case name."""
    with open(path, encoding="utf-8") as handle:
        doc = json.load(handle)

    data = CertipyData()
    block = _find_block(doc, "certificate templates")
    if isinstance(block, dict):
        candidates = block.values()
    elif isinstance(block, list):
        candidates = block
    else:
        candidates = []
    for item in candidates:
        if not isinstance(item, dict):
            continue
        template = _parse_template(item)
        if template.name:
            data.templates[template.name.lower()] = template

    ca_block = _find_block(doc, "certificate authorities")
    if isinstance(ca_block, dict):
        ca_items = list(ca_block.values())
    elif isinstance(ca_block, list):
        ca_items = ca_block
    else:
        ca_items = []
    for ca in ca_items:
        if not isinstance(ca, dict):
            continue
        lower = {str(k).lower(): v for k, v in ca.items()}
        data.ca_name = lower.get("ca name") or lower.get("caname") or data.ca_name
        data.ca_dns = lower.get("dns name") or lower.get("dnsname") or data.ca_dns
        if data.ca_dns:
            break

    return data
