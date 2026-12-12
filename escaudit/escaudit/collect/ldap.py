"""LDAP collection of every AD CS object the rules need.

All or nothing is not an option here: each object class is fetched in its own
try block so a partially readable directory still produces a usable document,
with the failure recorded in ``collection.ldap.errors``.
"""

from __future__ import annotations

import re

from ..constants import as_int
from .sd import binary_sd_to_aces, binary_sd_to_sddl

PKI_BASE_RELATIVE = "CN=Public Key Services,CN=Services"

# Well-known SIDs that need no directory lookup.
WELL_KNOWN_SIDS = {
    "S-1-0-0": "Nobody",
    "S-1-1-0": "Everyone",
    "S-1-2-0": "Local",
    "S-1-3-0": "Creator Owner",
    "S-1-5-9": "Enterprise Domain Controllers",
    "S-1-5-10": "Self",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-18": "SYSTEM",
    "S-1-5-32-544": "Administrators",
    "S-1-5-32-545": "Users",
    "S-1-5-32-546": "Guests",
    "S-1-5-32-547": "Power Users",
    "S-1-5-32-548": "Account Operators",
    "S-1-5-32-549": "Server Operators",
    "S-1-5-32-550": "Print Operators",
    "S-1-5-32-551": "Backup Operators",
    "S-1-5-32-552": "Replicators",
    "S-1-5-32-555": "Remote Desktop Users",
    "S-1-5-32-557": "Incoming Forest Trust Builders",
    "S-1-5-32-560": "Windows Authorization Access Group",
}

RID_NAMES = {
    500: "Administrator",
    502: "krbtgt",
    512: "Domain Admins",
    513: "Domain Users",
    515: "Domain Computers",
    516: "Domain Controllers",
    517: "Cert Publishers",
    518: "Schema Admins",
    519: "Enterprise Admins",
    520: "Group Policy Creator Owners",
    526: "Key Admins",
    527: "Enterprise Key Admins",
}

CA_CONTAINERS = {
    "CN=Certificate Templates": "Certificate Templates",
    "CN=Certification Authorities": "Certification Authorities",
    "CN=Enrollment Services": "Enrollment Services",
    "CN=NTAuthCertificates": "NTAuthCertificates",
    "CN=KRA": "KRA",
    "CN=OID": "OID",
    "CN=AIA": "AIA",
    "CN=CDP": "CDP",
}


def collect_ldap(
    document: dict,
    dc_ip: str,
    username: str,
    password: str | None,
    kerberos: bool = False,
    domain: str | None = None,
) -> dict:
    state = {"status": "failed", "dc": dc_ip, "errors": []}
    try:
        from ldap3 import ALL, KERBEROS, NTLM, SASL, Connection, Server
        from ldap3.protocol.microsoft import security_descriptor_control
    except Exception as exc:  # pragma: no cover
        state["errors"].append(f"ldap3 not available: {exc}")
        return state

    server = Server(dc_ip, get_info=ALL)
    try:
        if kerberos:
            connection = Connection(
                server,
                authentication=SASL,
                sasl_mechanism=KERBEROS,
                auto_bind=True,
            )
        else:
            bind_user = username
            if "\\" not in bind_user and "@" in bind_user:
                short, realm = bind_user.split("@", 1)
                bind_user = f"{realm.split('.')[0].upper()}\\{short}"
            connection = Connection(
                server,
                user=bind_user,
                password=password,
                authentication=NTLM,
                auto_bind=True,
            )
    except Exception as exc:
        state["errors"].append(f"bind failed: {exc}")
        return state

    try:
        config_nc = _root_dse_value(connection, "configurationNamingContext")
        default_nc = _root_dse_value(connection, "defaultNamingContext")
        root_domain = _root_dse_value(connection, "rootDomainNamingContext")
        if not config_nc and default_nc:
            config_nc = f"CN=Configuration,{default_nc}"
        if not default_nc:
            dom = domain or (username.split("@", 1)[1] if "@" in username else None)
            if dom:
                default_nc = ",".join(f"DC={part}" for part in dom.split("."))
                root_domain = root_domain or default_nc
                config_nc = f"CN=Configuration,{default_nc}"
        state["configuration_naming_context"] = config_nc
        state["default_naming_context"] = default_nc
        document["domain"] = _domain_from_dn(default_nc)
        document["forest"] = _domain_from_dn(root_domain)
        document["configuration_nc"] = config_nc

        pki_base = f"{PKI_BASE_RELATIVE},{config_nc}"
        try:
            sd_control = security_descriptor_control(sdflags=0x07)
            if not isinstance(sd_control, (list, tuple)) or len(sd_control) != 3:
                raise ValueError("control shape")
        except Exception:
            # ldap3 versions differ; the raw SD control is a 3-tuple.
            sd_control = ("1.2.840.113556.1.4.801", True, b"\x30\x03\x02\x01\x07")
        resolver = SidResolver(connection, default_nc)

        templates = _collect_templates(connection, pki_base, sd_control, resolver, state)
        document["templates"] = templates

        cas, services = _collect_enrollment_services(connection, pki_base, sd_control, resolver, state)
        document["cas"] = cas
        document["enrollment_services"] = services

        authority_objects = _search(
            connection,
            f"CN=Certification Authorities,{pki_base}",
            "(objectClass=certificationAuthority)",
            ["cn", "cACertificate", "nTSecurityDescriptor"],
            sd_control,
            state,
        )
        for obj in authority_objects:
            name = obj.get("cn")
            target = next((ca for ca in document["cas"] if ca.get("name") == name), None)
            if target is None:
                target = {"name": name, "certificate_templates": []}
                document["cas"].append(target)
            target.setdefault("dn", obj.get("distinguishedName"))
            if obj.get("cACertificate"):
                target.setdefault("cACertificate", obj["cACertificate"])
            if obj.get("aces"):
                target.setdefault("aces", obj["aces"])
            if obj.get("security_descriptor"):
                target.setdefault("security_descriptor", obj["security_descriptor"])

        document["ntauth"] = _collect_ntauth(connection, pki_base, sd_control, resolver, state)
        document["oid_objects"] = _collect_oids(connection, pki_base, sd_control, resolver, state)
        document["kra_objects"] = _search(
            connection,
            f"CN=KRA,{pki_base}",
            "(objectClass=*)",
            ["cn", "cACertificate", "nTSecurityDescriptor"],
            sd_control,
            state,
        )
        document["containers"] = _collect_containers(connection, pki_base, sd_control, resolver, state)

        # Resolve trustee names for every ACE collected so far.
        resolver.resolve_all(document)

        state["status"] = "ok" if not state["errors"] else "partial"
        state["counts"] = {
            "templates": len(document["templates"]),
            "cas": len(document["cas"]),
            "containers": len(document["containers"]),
            "oid_objects": len(document["oid_objects"]),
            "kra_objects": len(document["kra_objects"]),
        }
    except Exception as exc:  # pragma: no cover - live directory dependent
        state["errors"].append(f"collection aborted: {exc}")
        state["status"] = "partial" if document.get("templates") else "failed"
    finally:
        try:
            connection.unbind()
        except Exception:
            pass
    return state


# --------------------------------------------------------------------------
# Object collection
# --------------------------------------------------------------------------


def _collect_templates(connection, pki_base, sd_control, resolver, state) -> list[dict]:
    rows = _search(
        connection,
        f"CN=Certificate Templates,{pki_base}",
        "(objectClass=pKICertificateTemplate)",
        ["*", "nTSecurityDescriptor"],
        sd_control,
        state,
    )
    templates = []
    for row in rows:
        templates.append(
            {
                "name": row.get("cn") or row.get("name"),
                "dn": row.get("distinguishedName"),
                "display_name": row.get("displayName"),
                "revision": as_int(row.get("revision")),
                "schema_version": as_int(row.get("msPKI-Template-Schema-Version")),
                "flags": as_int(row.get("flags")),
                "enrollment_flags": as_int(row.get("msPKI-Enrollment-Flag")),
                "name_flags": as_int(row.get("msPKI-Certificate-Name-Flag")),
                "private_key_flags": as_int(row.get("msPKI-Private-Key-Flag")),
                "ra_signature": as_int(row.get("msPKI-RA-Signature")),
                "minimal_key_size": as_int(row.get("msPKI-Minimal-Key-Size")),
                "eku": _list(row.get("pKIExtendedKeyUsage")),
                "application_policies": _list(row.get("msPKI-Certificate-Application-Policy")),
                "ra_application_policies": _list(row.get("msPKI-RA-Application-Policies")),
                "certificate_policy": _list(row.get("msPKI-Certificate-Policy")),
                "critical_extensions": _list(row.get("pKICriticalExtensions")),
                "validity_period": row.get("pKIExpirationPeriod"),
                "security_descriptor": row.get("security_descriptor"),
                "aces": row.get("aces") or [],
            }
        )
        resolver.add_aces(row.get("aces") or [])
    return templates


def _collect_enrollment_services(connection, pki_base, sd_control, resolver, state):
    rows = _search(
        connection,
        f"CN=Enrollment Services,{pki_base}",
        "(objectClass=pKIEnrollmentService)",
        ["cn", "dNSHostName", "certificateTemplates", "cACertificate", "nTSecurityDescriptor"],
        sd_control,
        state,
    )
    cas = []
    services = []
    for row in rows:
        entry = {
            "name": row.get("cn"),
            "dn": row.get("distinguishedName"),
            "dns_host_name": row.get("dNSHostName"),
            "certificate_templates": _list(row.get("certificateTemplates")),
            "ca_certificate": _certificate_summary(row.get("cACertificate")),
            "security_descriptor": row.get("security_descriptor"),
            "aces": row.get("aces") or [],
        }
        services.append(entry)
        cas.append(
            {
                "name": row.get("cn"),
                "dn": row.get("distinguishedName"),
                "dns_host_name": row.get("dNSHostName"),
                "certificate_templates": list(entry["certificate_templates"]),
                "ca_certificate": entry["ca_certificate"],
                "security_descriptor": row.get("security_descriptor"),
                "aces": row.get("aces") or [],
            }
        )
        resolver.add_aces(row.get("aces") or [])
    return cas, services


def _collect_ntauth(connection, pki_base, sd_control, resolver, state) -> list[dict]:
    rows = _search(
        connection,
        f"CN=NTAuthCertificates,{pki_base}",
        "(objectClass=*)",
        ["cn", "cACertificate", "nTSecurityDescriptor"],
        sd_control,
        state,
    )
    for row in rows:
        row["name"] = "NTAuthCertificates"
        row["certificate_count"] = len(_list(row.get("cACertificate")))
        row.pop("cACertificate", None)
        resolver.add_aces(row.get("aces") or [])
    return rows


def _collect_oids(connection, pki_base, sd_control, resolver, state) -> list[dict]:
    rows = _search(
        connection,
        f"CN=OID,{pki_base}",
        "(objectClass=msPKI-Enterprise-Oid)",
        ["cn", "displayName", "msDS-OIDToGroupLink", "msPKI-OID-CPS", "nTSecurityDescriptor"],
        sd_control,
        state,
    )
    out = []
    for row in rows:
        out.append(
            {
                "name": row.get("cn"),
                "dn": row.get("distinguishedName"),
                "display_name": row.get("displayName"),
                "oid": row.get("cn"),
                "group_link": row.get("msDS-OIDToGroupLink"),
                "aces": row.get("aces") or [],
            }
        )
        resolver.add_aces(row.get("aces") or [])
    return out


def _collect_containers(connection, pki_base, sd_control, resolver, state) -> list[dict]:
    containers = []
    for relative, label in CA_CONTAINERS.items():
        base_dn = f"{relative},{pki_base}"
        rows = _search(
            connection,
            base_dn,
            "(objectClass=*)",
            ["cn", "nTSecurityDescriptor", "distinguishedName"],
            sd_control,
            state,
        )
        for row in rows:
            # The search is a subtree search: without this, every certificate
            # template is collected again under the "Certificate Templates"
            # label with its own ACL, and ESC5 attributes a template ACE to
            # the container (live run 03/12/2026).
            dn = str(row.get("distinguishedName") or "")
            if dn.casefold() != base_dn.casefold():
                continue
            containers.append(
                {
                    "name": label,
                    "dn": row.get("distinguishedName"),
                    "security_descriptor": row.get("security_descriptor"),
                    "aces": row.get("aces") or [],
                }
            )
            resolver.add_aces(row.get("aces") or [])
    return containers


# --------------------------------------------------------------------------
# ldap3 helpers
# --------------------------------------------------------------------------


def _search(connection, base, filter_text, attributes, sd_control, state):
    # base_is_object is not needed: the LDAP filter already decides whether the
    # base object itself matches or only its children.
    controls = [sd_control] if sd_control else []
    try:
        ok = connection.search(
            base,
            filter_text,
            attributes=attributes,
            controls=controls,
            size_limit=0,
        )
    except Exception as exc:
        state["errors"].append(f"search failed on {base}: {exc}")
        return []
    if not ok:
        result = getattr(connection, "result", {}) or {}
        if result.get("result") not in (0, None):
            state["errors"].append(f"search on {base}: {result.get('description')} {result.get('message')}")
        return []

    rows = []
    for entry in connection.response or []:
        if entry.get("type") != "searchResEntry":
            continue
        attributes_map = entry.get("attributes") or {}
        row = _normalize(attributes_map)
        raw_sd = row.pop("nTSecurityDescriptor", None)
        if raw_sd:
            row["security_descriptor"] = binary_sd_to_sddl(raw_sd)
            row["aces"] = binary_sd_to_aces(raw_sd)
        rows.append(row)
    return rows


def _normalize(attributes_map: dict) -> dict:
    row: dict = {}
    for key, value in attributes_map.items():
        if isinstance(value, list):
            value = value[0] if len(value) == 1 else value
        row[key] = value
    return row


def _list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v is not None]
    return [str(value)]


def _root_dse_value(connection, attribute: str):
    info = getattr(connection, "server", None)
    if info is not None and getattr(info, "info", None) is not None:
        value = getattr(info.info, attribute, None)
        if value:
            return str(value)
    # Some ldap3 builds do not populate server.info on an NTLM bind; ask the
    # RootDSE directly.
    try:
        from ldap3 import BASE
        connection.search("", "(objectClass=*)", attributes=[attribute], search_scope=BASE)
        if connection.entries:
            value = connection.entries[0][attribute].value
            if value:
                return str(value)
    except Exception:
        pass
    return None


def _domain_from_dn(dn: str | None) -> str | None:
    if not dn:
        return None
    parts = re.findall(r"DC=([^,]+)", dn)
    return ".".join(parts) if parts else None


def _certificate_summary(values):
    """Keep the metadata the rules need, not the DER blob."""
    if not values:
        return None
    der = values[0] if isinstance(values, (list, tuple)) else values
    summary = {"present": True, "length": len(der) if hasattr(der, "__len__") else None}
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes

        cert = x509.load_der_x509_certificate(der)
        summary["subject"] = cert.subject.rfc4514_string()
        summary["issuer"] = cert.issuer.rfc4514_string()
        not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
        summary["not_after"] = not_after.strftime("%Y-%m-%dT%H:%M:%SZ")
        summary["sha1"] = cert.fingerprint(hashes.SHA1()).hex()
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            summary["basic_constraints_ca"] = bool(bc.ca)
            summary["path_length"] = bc.path_length
        except Exception:
            pass
    except Exception:
        pass
    return summary


class SidResolver:
    """Resolve trustee SIDs to names, locally first and then over LDAP."""

    def __init__(self, connection, domain_nc: str | None):
        self.connection = connection
        self.domain_nc = domain_nc
        self.domain_sid = None
        self.cache: dict[str, str] = {}
        self.pending: set[str] = set()
        if domain_nc:
            self.domain_sid = self._domain_sid(domain_nc)

    def _domain_sid(self, domain_nc: str):
        try:
            self.connection.search(
                domain_nc,
                "(objectClass=domainDNS)",
                attributes=["objectSid"],
                size_limit=1,
            )
            for entry in self.connection.response or []:
                raw = (entry.get("attributes") or {}).get("objectSid")
                if raw:
                    return _sid_from_bytes(raw[0] if isinstance(raw, list) else raw)
        except Exception:
            return None
        return None

    def add_aces(self, aces) -> None:
        for ace in aces or []:
            sid = ace.get("trustee_sid")
            if sid and sid not in self.cache:
                self.pending.add(sid)

    def resolve_all(self, document: dict) -> None:
        for sid in list(self.pending):
            self._resolve_one(sid)
        for holder in _iter_objects(document):
            for ace in holder.get("aces") or []:
                sid = ace.get("trustee_sid")
                if sid and sid in self.cache:
                    ace["trustee"] = self.cache[sid]

    def _resolve_one(self, sid: str) -> None:
        if sid in self.cache:
            return
        if sid in WELL_KNOWN_SIDS:
            self.cache[sid] = WELL_KNOWN_SIDS[sid]
            return
        if self.domain_sid and sid.startswith(self.domain_sid + "-"):
            rid = int(sid.rsplit("-", 1)[1])
            if rid in RID_NAMES:
                self.cache[sid] = RID_NAMES[rid]
                return
        name = self._lookup(sid)
        if name:
            self.cache[sid] = name

    def _lookup(self, sid: str):
        if not self.domain_nc:
            return None
        try:
            escaped = _sid_to_filter_escaped(sid)
            if not escaped:
                return None
            self.connection.search(
                self.domain_nc,
                f"(objectSid={escaped})",
                attributes=["sAMAccountName", "cn"],
                size_limit=2,
            )
            for entry in self.connection.response or []:
                attributes = entry.get("attributes") or {}
                return attributes.get("sAMAccountName") or attributes.get("cn")
        except Exception:
            return None
        return None


def _iter_objects(document: dict):
    for key in ("templates", "cas", "containers", "oid_objects", "kra_objects", "ntauth", "enrollment_services"):
        for obj in document.get(key) or []:
            if isinstance(obj, dict):
                yield obj


def _sid_from_bytes(raw) -> str | None:
    try:
        count = raw[1]
        authority = int.from_bytes(raw[2:8], "big")
        subs = [int.from_bytes(raw[8 + i * 4 : 12 + i * 4], "little") for i in range(count)]
        return "S-" + str(raw[0]) + "-" + str(authority) + "".join(f"-{s}" for s in subs)
    except Exception:
        return None


def _sid_to_filter_escaped(sid: str) -> str | None:
    try:
        parts = sid.split("-")
        revision = int(parts[1])
        authority = int(parts[2])
        subs = [int(p) for p in parts[3:]]
        data = bytes([revision, len(subs)]) + authority.to_bytes(6, "big")
        for sub in subs:
            data += sub.to_bytes(4, "little")
        return "".join("\\%02x" % byte for byte in data)
    except Exception:
        return None
