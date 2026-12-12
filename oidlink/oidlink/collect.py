"""Collection and JSON normalisation.

Live LDAP returns raw attributes. `normalise` turns either the live document
or a hand-written JSON fixture into the one shape `analyze` reads, so the
tests never need a domain controller.
"""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path

from .constants import group_scope, is_security_group
from . import sd

TEMPLATE_ATTRS = [
    "name",
    "displayName",
    "msPKI-Certificate-Policy",
    "msPKI-RA-Policies",
    "msPKI-Enrollment-Flag",
    "msPKI-Template-Schema-Version",
    "pKIExtendedKeyUsage",
    "nTSecurityDescriptor",
]

OID_ATTRS = [
    "cn",
    "displayName",
    "msPKI-Cert-Template-OID",
    "msDS-OIDToGroupLink",
]

GROUP_ATTRS = ["name", "groupType", "member", "distinguishedName"]


# --------------------------------------------------------------------------
# Live LDAP
# --------------------------------------------------------------------------


def connect_ldap(dc_ip: str, username: str, password: str | None, timeout: int = 15):
    from ldap3 import ALL, NTLM, SIMPLE, Connection, Server

    server = Server(dc_ip, get_info=ALL, connect_timeout=timeout)
    if "\\" in username:
        domain, user = username.split("\\", 1)
        connection = Connection(
            server,
            user=user,
            password=password or "",
            authentication=NTLM,
            auto_bind=True,
            receive_timeout=timeout,
        )
    else:
        connection = Connection(
            server,
            user=username,
            password=password or "",
            authentication=SIMPLE,
            auto_bind=True,
            receive_timeout=timeout,
        )
    return server, connection


def naming_contexts(server, connection) -> tuple[str | None, str | None]:
    config_nc = None
    default_nc = None
    info = getattr(server, "info", None)
    if info is not None and getattr(info, "other", None):
        config_nc = _first(info.other.get("configurationNamingContext"))
        default_nc = _first(info.other.get("defaultNamingContext"))
    if not config_nc or not default_nc:
        from ldap3 import BASE

        connection.search("", "(objectClass=*)", search_scope=BASE, attributes=["configurationNamingContext", "defaultNamingContext"])
        if connection.entries:
            entry = connection.entries[0]
            config_nc = config_nc or _entry_str(entry, "configurationNamingContext")
            default_nc = default_nc or _entry_str(entry, "defaultNamingContext")
    return config_nc, default_nc


def collect_live(dc_ip: str, username: str, password: str | None, ca_name: str | None = None) -> dict:
    from ldap3 import BASE, SUBTREE

    server, connection = connect_ldap(dc_ip, username, password)
    try:
        config_nc, default_nc = naming_contexts(server, connection)
        if not config_nc:
            raise RuntimeError("could not read configurationNamingContext from the rootDSE")
        services = f"CN=Public Key Services,CN=Services,{config_nc}"
        template_base = f"CN=Certificate Templates,{services}"
        oid_base = f"CN=OID,{services}"
        # pKIEnrollmentService lives under CN=Enrollment Services, not under
        # CN=Certification Authorities (that container holds the CA certificate
        # objects). The first live run used Certification Authorities and came
        # back with an empty certificateTemplates list (wave 3 block 6).
        ca_container = f"CN=Enrollment Services,{services}"

        document: dict = {
            "source": "ldap",
            "domain": _domain_from_dn(default_nc),
            "templates": [],
            "oids": [],
            "groups": [],
            "ca": {"name": None, "certificate_templates": [], "ca_certificates": []},
            "errors": [],
        }

        connection.search(template_base, "(objectClass=pKICertificateTemplate)", search_scope=SUBTREE, attributes=TEMPLATE_ATTRS)
        for entry in connection.entries:
            template = {
                "name": _entry_str(entry, "name"),
                "display_name": _entry_str(entry, "displayName"),
                "policy_oids": _entry_values(entry, "msPKI-Certificate-Policy"),
                "ra_policy_oids": _entry_values(entry, "msPKI-RA-Policies"),
                "enrollment_flags": _entry_int(entry, "msPKI-Enrollment-Flag"),
                "schema_version": _entry_int(entry, "msPKI-Template-Schema-Version"),
                "ekus": _entry_values(entry, "pKIExtendedKeyUsage"),
                "aces": [],
                "sddl": None,
            }
            raw = _raw_attribute(entry, "nTSecurityDescriptor")
            if raw:
                try:
                    template["aces"] = sd.parse_security_descriptor(raw)["aces"]
                except sd.SecurityDescriptorError as exc:
                    template["acl_error"] = str(exc)
            else:
                template["acl_error"] = (
                    "nTSecurityDescriptor returned empty; the bound principal lacks READ_CONTROL "
                    "(rerun as Administrator to decide enrollability)"
                    if _has_attribute(entry, "nTSecurityDescriptor")
                    else "nTSecurityDescriptor not returned by the DC"
                )
            document["templates"].append(template)

        connection.search(oid_base, "(objectClass=msPKI-Enterprise-Oid)", search_scope=SUBTREE, attributes=OID_ATTRS)
        for entry in connection.entries:
            oid_value = _entry_str(entry, "msPKI-Cert-Template-OID") or _entry_str(entry, "cn")
            document["oids"].append(
                {
                    "cn": _entry_str(entry, "cn"),
                    "display_name": _entry_str(entry, "displayName"),
                    "oid": oid_value,
                    "link_group": _entry_str(entry, "msDS-OIDToGroupLink"),
                }
            )

        if ca_name:
            ca_base = f"CN={_escape_dn(ca_name)},{ca_container}"
            connection.search(ca_base, "(objectClass=*)", search_scope=BASE, attributes=["name", "certificateTemplates", "cACertificate"])
            entries = list(connection.entries)
        else:
            connection.search(ca_container, "(objectClass=pKIEnrollmentService)", search_scope=SUBTREE, attributes=["name", "certificateTemplates", "cACertificate"])
            entries = list(connection.entries)
        if entries:
            ca_entry = entries[0]
            document["ca"] = {
                "name": _entry_str(ca_entry, "name"),
                "certificate_templates": _entry_values(ca_entry, "certificateTemplates"),
                "ca_certificates": [_b64(value) for value in _raw_values(ca_entry, "cACertificate")],
            }
        else:
            document["errors"].append("no pKIEnrollmentService object found under CN=Certification Authorities")

        link_dns = sorted(
            {
                oid["link_group"]
                for oid in document["oids"]
                if oid.get("link_group")
            }
        )
        for dn in link_dns:
            try:
                connection.search(dn, "(objectClass=*)", search_scope=BASE, attributes=GROUP_ATTRS)
            except Exception as exc:
                document["groups"].append({"dn": dn, "error": f"group read failed: {exc}"})
                continue
            if not connection.entries:
                document["groups"].append({"dn": dn, "error": "group not found"})
                continue
            group_entry = connection.entries[0]
            members = _entry_values(group_entry, "member")
            document["groups"].append(
                {
                    "dn": dn,
                    "name": _entry_str(group_entry, "name"),
                    "group_type": _entry_int(group_entry, "groupType"),
                    "members": members,
                    "member_count": len(members),
                }
            )
        return document
    finally:
        try:
            connection.unbind()
        except Exception:
            pass


def _first(value):
    if isinstance(value, (list, tuple)):
        return str(value[0]) if value else None
    return str(value) if value else None


def _domain_from_dn(dn: str | None) -> str | None:
    if not dn:
        return None
    parts = []
    for component in dn.split(","):
        if component.strip().upper().startswith("DC="):
            parts.append(component.strip()[3:])
    return ".".join(parts) if parts else None


def _escape_dn(value: str) -> str:
    return "".join("\\" + char if char in ',+"\\<>;' else char for char in value)


def _entry(entry, name: str):
    try:
        return entry[name]
    except Exception:
        return None


def _entry_str(entry, name: str):
    attribute = _entry(entry, name)
    if attribute is None:
        return None
    value = attribute.value
    if isinstance(value, (list, tuple)):
        return str(value[0]) if value else None
    return str(value) if value is not None else None


def _entry_values(entry, name: str) -> list[str]:
    attribute = _entry(entry, name)
    if attribute is None:
        return []
    values = attribute.values if attribute.values is not None else [attribute.value]
    return [str(value) for value in values if value is not None]


def _entry_int(entry, name: str):
    text = _entry_str(entry, name)
    return _to_int(text)


def _raw_attribute(entry, name: str):
    values = _raw_values(entry, name)
    return values[0] if values else None


def _raw_values(entry, name: str) -> list[bytes]:
    # ldap3's abstract Entry exposes raw values as ``entry_raw_attributes``;
    # only the low-level response objects use ``raw_attributes``. Without this
    # fallback every nTSecurityDescriptor read came back empty on the live DC
    # (wave 3 block 6, first run).
    attributes = getattr(entry, "raw_attributes", None)
    if not attributes:
        attributes = getattr(entry, "entry_raw_attributes", None) or {}
    for key, value in attributes.items():
        if key.casefold() == name.casefold() or key.casefold().startswith(name.casefold() + ";"):
            if isinstance(value, (list, tuple)):
                return [bytes(item) for item in value if item is not None]
            return [bytes(value)] if value is not None else []
    return []


def _has_attribute(entry, name: str) -> bool:
    attributes = getattr(entry, "raw_attributes", None)
    if not attributes:
        attributes = getattr(entry, "entry_raw_attributes", None) or {}
    return any(
        key.casefold() == name.casefold() or key.casefold().startswith(name.casefold() + ";")
        for key in attributes
    )


def _b64(value) -> str:
    if isinstance(value, (bytes, bytearray)):
        return base64.b64encode(bytes(value)).decode("ascii")
    return str(value)


# --------------------------------------------------------------------------
# Normalisation
# --------------------------------------------------------------------------


def normalise(document: dict | None) -> dict:
    raw = dict(document or {})
    ca_raw = raw.get("ca") or {}
    ca = {
        "name": ca_raw.get("name") or ca_raw.get("cn") or raw.get("ca_name"),
        "dn": ca_raw.get("dn"),
        "certificate_templates": _list(ca_raw.get("certificate_templates") or ca_raw.get("certificateTemplates")),
        "ca_certificates": _list(ca_raw.get("ca_certificates") or ca_raw.get("cACertificate"), split=False),
    }
    templates = [_normalise_template(item) for item in _list(raw.get("templates")) if isinstance(item, dict)]
    oids = [_normalise_oid(item) for item in _list(raw.get("oids") or raw.get("oid_objects")) if isinstance(item, dict)]
    groups = [_normalise_group(item) for item in _list(raw.get("groups")) if isinstance(item, dict)]
    return {
        "source": raw.get("source") or "json",
        "domain": raw.get("domain"),
        "ca": ca,
        "templates": templates,
        "oids": oids,
        "groups": groups,
        "errors": list(raw.get("errors") or []),
    }


def _normalise_template(raw: dict) -> dict:
    return {
        "name": str(raw.get("name") or raw.get("cn") or raw.get("display_name") or ""),
        "display_name": raw.get("display_name") or raw.get("displayName"),
        "policy_oids": _list(raw.get("policy_oids") or raw.get("msPKI-Certificate-Policy") or raw.get("certificate_policies")),
        "ra_policy_oids": _list(raw.get("ra_policy_oids") or raw.get("msPKI-RA-Policies")),
        "enrollment_flags": _to_int(raw.get("enrollment_flags", raw.get("msPKI-Enrollment-Flag", raw.get("flags")))) or 0,
        "schema_version": _to_int(raw.get("schema_version") or raw.get("msPKI-Template-Schema-Version")),
        "ekus": _list(raw.get("ekus") or raw.get("pKIExtendedKeyUsage")),
        "aces": [ace for ace in (raw.get("aces") or []) if isinstance(ace, dict)],
        "sddl": raw.get("sddl"),
        "acl_error": raw.get("acl_error"),
    }


def _normalise_oid(raw: dict) -> dict:
    return {
        "cn": raw.get("cn"),
        "display_name": raw.get("display_name") or raw.get("displayName"),
        "oid": str(raw.get("oid") or raw.get("msPKI-Cert-Template-OID") or raw.get("cn") or ""),
        "link_group": raw.get("link_group") or raw.get("msDS-OIDToGroupLink"),
    }


def _normalise_group(raw: dict) -> dict:
    members = _list(raw.get("members") or raw.get("member"))
    group_type = raw.get("group_type", raw.get("groupType"))
    count = raw.get("member_count")
    if count is None:
        count = len(members)
    security = raw.get("security")
    if security is None:
        security = is_security_group(group_type)
    return {
        "dn": raw.get("dn") or raw.get("distinguishedName"),
        "name": raw.get("name") or raw.get("cn"),
        "group_type": _to_int(group_type),
        "scope": raw.get("scope") or group_scope(group_type),
        "security": security,
        "members": members,
        "member_count": _to_int(count) or 0,
        "error": raw.get("error"),
    }


def _list(value, split: bool = True) -> list:
    if value is None:
        return []
    if isinstance(value, dict):
        return [value]
    if isinstance(value, (list, tuple, set)):
        output: list = []
        for item in value:
            output.extend(_list(item, split=split))
        return output
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        if split and re.search(r"[,\s]", text):
            return [part for part in re.split(r"[,\s]+", text) if part]
        return [text]
    return [value]


def _to_int(value):
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    try:
        return int(str(value), 0)
    except ValueError:
        try:
            return int(str(value))
        except ValueError:
            return None


# --------------------------------------------------------------------------
# certlog JSONL
# --------------------------------------------------------------------------


def load_certlog(path: str) -> dict:
    """Read issued-certificate policies from a JSONL certlog.

    One JSON object per line. `cert.policies` is the canonical path; a flat
    `policies` key is accepted too. Each list item may be an OID string or an
    object with an `oid` / `policy_oid` key.
    """
    records: list[dict] = []
    errors: list[str] = []
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"line {number}: invalid JSON: {exc}")
            continue
        policies = _certlog_policies(data)
        if policies is None:
            errors.append(f"line {number}: no cert.policies list")
            continue
        records.append(
            {
                "line": number,
                "policies": policies,
                "request_id": data.get("request_id") or data.get("RequestID"),
                "serial": data.get("serial") or data.get("SerialNumber"),
            }
        )
    return {"path": path, "records": records, "errors": errors}


def _certlog_policies(data: dict) -> list[str] | None:
    candidates = []
    cert = data.get("cert")
    if isinstance(cert, dict):
        candidates.extend([cert.get("policies"), cert.get("certificate_policies")])
    candidates.append(data.get("policies"))
    certificate = data.get("certificate")
    if isinstance(certificate, dict):
        candidates.extend([certificate.get("policies"), certificate.get("certificate_policies")])
    for candidate in candidates:
        if candidate is None:
            continue
        policies: list[str] = []
        for item in _list(candidate):
            if isinstance(item, dict):
                value = item.get("oid") or item.get("policy_oid") or item.get("policyIdentifier")
            else:
                value = item
            if value:
                text = str(value)
                if text not in policies:
                    policies.append(text)
        return policies
    return None


__all__ = ["collect_live", "connect_ldap", "load_certlog", "naming_contexts", "normalise"]
