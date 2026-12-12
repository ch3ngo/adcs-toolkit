"""AD-side enumeration for CEP/CES (H15): services, URLs, and who can write them.

What lives where:

* ``CN=Enrollment Services,CN=Public Key Services,CN=Services,<Configuration NC>``
  holds one ``pKIEnrollmentService`` object per CA. The ``msPKI-Enrollment-Servers``
  attribute (schemaIDGUID f22bd38f-a1d0-4832-8b28-0331438886a6, [MS-ADA2] /
  win32 adschema page) lists that CA's CES endpoints. Writing it redirects
  every policy-driven client of that CA, which is the H15 rogue-CES primitive.
* The value format is a multi-valued string; each value is newline separated
  fields: priority, authentication type, renewal-only, URI, and (2012 R2+)
  key-based-renewal. The open specs publish the attribute (MS-ADA2) and the
  CAURI equivalents (MS-XCEP 3.1.4.1.3.5), but not this string layout; the
  layout below is what AD writes and what certutil/PKI module read, verified
  against the msldap parser (index 3 is the URI) and the SysadminsLV
  ``PolicyEnrollEndpointUri`` fields. The lab step records a certutil dump and
  an ldapsearch so the layout is confirmed on 2025 rather than assumed.
* CEP URLs are configured on clients by GPO / the registry
  ``HKLM\\SOFTWARE\\Policies\\Microsoft\\Cryptography\\PolicyServers``. AD does
  not hold them by default, so the CEP scan here is a best-effort substring
  sweep of the Public Key Services subtree and reports "none found" when the
  directory has no copy.

ACL analysis answers H15's precondition: which principals hold an allow ACE
that can rewrite the attribute. Matching covers a direct WRITE_PROP ACE with
the attribute GUID, an object-type-less WRITE_PROP, GenericWrite/GenericAll,
WriteDacl and WriteOwner (the latter two allow taking ownership and granting
the write). Deny ACEs are reported but not subtracted: an explicit deny can
still be overridden by ownership, and the lab records both.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

MS_PKI_ENROLLMENT_SERVERS_GUID = "f22bd38f-a1d0-4832-8b28-0331438886a6"

# msPKI-Enrollment-Servers authentication field. The values line up with the
# MS-XCEP CAURI clientAuthentication enumeration (1 anonymous, 2 Kerberos,
# 4 username/password, 8 certificate).
AUTH_TYPES: dict[int, str] = {
    1: "Anonymous",
    2: "Kerberos",
    4: "UsernamePassword",
    8: "Certificate",
}

# ACE masks that allow writing the attribute.
ADS_RIGHT_DS_WRITE_PROP = 0x00000020
GENERIC_ALL = 0x10000000
GENERIC_WRITE = 0x40000000
WRITE_DAC = 0x00040000
WRITE_OWNER = 0x00080000
FULL_CONTROL = 0x000F01FF

# Candidate URL in a string attribute, then filtered for CEP markers. A plain
# substring regex on "ADPolicyProvider" truncates at the underscore boundary.
URL_RE = re.compile(r"https?://[^\s,;\"'<>]+", re.IGNORECASE)
CEP_MARKERS = ("_CEP_", "/CEP", "ADPolicyProvider")


@dataclass
class EnrollServer:
    priority: int
    authentication: int
    renewal_only: bool
    uri: str
    key_based_renewal: bool | None = None
    raw: str = ""

    @property
    def auth_name(self) -> str:
        return AUTH_TYPES.get(self.authentication, "Unknown(%d)" % self.authentication)

    def __str__(self) -> str:
        return "priority=%d auth=%s renewalOnly=%s kbRenewal=%s %s" % (
            self.priority,
            self.auth_name,
            self.renewal_only,
            self.key_based_renewal,
            self.uri,
        )


@dataclass
class Ace:
    ace_type: int
    trustee: str
    mask: int
    object_type: str | None = None
    inherited: bool = False

    @property
    def allowed(self) -> bool:
        return self.ace_type in (0x00, 0x05, 0x09, 0x0B)

    @property
    def denied(self) -> bool:
        return self.ace_type in (0x01, 0x06, 0x0A, 0x0C)


@dataclass
class EnrollmentServiceObject:
    dn: str
    name: str
    dns_host_name: str | None = None
    ca_subject: str | None = None
    templates: list[str] = field(default_factory=list)
    servers: list[EnrollServer] = field(default_factory=list)
    writers: list[tuple[str, str]] = field(default_factory=list)
    aces: list[Ace] = field(default_factory=list)


@dataclass
class EnumResult:
    services: list[EnrollmentServiceObject] = field(default_factory=list)
    cep_urls: list[tuple[str, str]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _truthy(value: str) -> bool:
    return value.strip().lower() in ("1", "true", "yes")


def decode_enrollment_servers(values: list[str] | str | None) -> list[EnrollServer]:
    """Decode the ``msPKI-Enrollment-Servers`` multi-string.

    Each value: ``priority\\nauth\\nrenewalOnly\\nuri[\\nkeyBasedRenewal]``.
    Tolerates CRLF, spaces around fields, and a missing trailing field.
    """
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    servers: list[EnrollServer] = []
    for value in values:
        if not value:
            continue
        fields = [part.strip() for part in str(value).replace("\r\n", "\n").split("\n")]
        fields = [part for part in fields if part != ""]
        if len(fields) < 4:
            continue
        try:
            priority = int(fields[0])
            authentication = int(fields[1])
        except ValueError:
            continue
        uri = fields[3]
        key_based = _truthy(fields[4]) if len(fields) >= 5 else None
        servers.append(
            EnrollServer(
                priority=priority,
                authentication=authentication,
                renewal_only=_truthy(fields[2]),
                uri=uri,
                key_based_renewal=key_based,
                raw=str(value),
            )
        )
    servers.sort(key=lambda item: item.priority)
    return servers


def _guid(value: bytes | str | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value.lower() or None
    if len(value) != 16:
        return None
    import uuid

    return str(uuid.UUID(bytes_le=bytes(value))).lower()


def parse_aces(descriptor: bytes) -> list[Ace]:
    """Decode a self-relative security descriptor into flat ACE records."""
    if not descriptor:
        return []
    from impacket.ldap import ldaptypes

    sd = ldaptypes.SR_SECURITY_DESCRIPTOR(data=descriptor)
    dacl = sd["Dacl"]
    if dacl in (b"", None) or not hasattr(dacl, "aces"):
        return []
    aces: list[Ace] = []
    for raw in dacl.aces:
        ace_type = raw["AceType"]
        body = raw["Ace"]
        mask = body["Mask"]["Mask"]
        object_type = None
        if ace_type in (0x05, 0x06, 0x07, 0x08, 0x0B, 0x0C):
            if body["Flags"] & 0x01:
                object_type = _guid(body["ObjectType"])
        try:
            trustee = body["Sid"].formatCanonical()
        except Exception:
            trustee = "unknown"
        aces.append(
            Ace(
                ace_type=ace_type,
                trustee=trustee,
                mask=mask,
                object_type=object_type,
                inherited=bool(raw["AceFlags"] & 0x10),
            )
        )
    return aces


def writers_for(aces: list[Ace], attribute_guid: str = MS_PKI_ENROLLMENT_SERVERS_GUID) -> list[tuple[str, str]]:
    """Return ``(trustee, right)`` for allow ACEs that can rewrite the attribute."""
    target = attribute_guid.lower()
    found: list[tuple[str, str]] = []
    for ace in aces:
        if not ace.allowed:
            continue
        rights: list[str] = []
        if ace.mask & GENERIC_ALL or (ace.mask & FULL_CONTROL) == FULL_CONTROL:
            rights.append("FullControl")
        if ace.mask & GENERIC_WRITE:
            rights.append("GenericWrite")
        if ace.mask & WRITE_DAC:
            rights.append("WriteDacl")
        if ace.mask & WRITE_OWNER:
            rights.append("WriteOwner")
        if ace.mask & ADS_RIGHT_DS_WRITE_PROP:
            if ace.object_type in (None, target):
                rights.append("WriteProperty(msPKI-Enrollment-Servers)" if ace.object_type else "WriteProperty(any)")
        for right in rights:
            found.append((ace.trustee, right))
    return found


def _text_values(values: list[object] | None) -> list[str]:
    decoded: list[str] = []
    for value in values or []:
        if isinstance(value, bytes):
            decoded.append(value.decode("utf-8", "replace"))
        elif hasattr(value, "asOctets"):
            decoded.append(value.asOctets().decode("utf-8", "replace"))
        else:
            decoded.append(str(value))
    return decoded


@dataclass
class Entry:
    dn: str
    attributes: dict[str, list[str]]
    descriptor: bytes | None = None


class LdapLive:
    """Minimal ldap3 adapter: search(base, filter, attributes) -> [Entry].

    NTLM uses ldap3's built-in implementation. Kerberos uses the SASL GSSAPI
    branch, which needs a ccache from kinit and python-gssapi. LDAPS is
    available with ``--ldaps`` for environments that require signing.
    """

    def __init__(
        self,
        dc_ip: str,
        username: str | None = None,
        password: str | None = None,
        domain: str | None = None,
        use_ssl: bool = False,
        auth: str = "ntlm",
    ):
        import ldap3

        self._ldap3 = ldap3
        host = dc_ip
        port = 636 if use_ssl else 389
        server = ldap3.Server(host, port=port, use_ssl=use_ssl, get_info=ldap3.ALL)
        if auth == "kerberos":
            connection = ldap3.Connection(
                server, authentication=ldap3.KERBEROS, auto_bind=True, receive_timeout=30
            )
        elif username:
            user = "%s\\%s" % (domain, username) if domain else username
            connection = ldap3.Connection(
                server,
                user=user,
                password=password or "",
                authentication=ldap3.NTLM,
                auto_bind=True,
                receive_timeout=30,
            )
        else:
            connection = ldap3.Connection(server, authentication=ldap3.ANONYMOUS, auto_bind=True)
        self.connection = connection
        self.configuration_nc = getattr(server.info, "other", {}).get("configurationNamingContext", [None])[0]

    def search(self, base: str, ldap_filter: str, attributes: list[str], want_sd: bool = False) -> list[Entry]:
        ldap3 = self._ldap3
        controls = None
        if want_sd:
            from ldap3.protocol.microsoft import security_descriptor_control

            controls = security_descriptor_control(sdflags=0x04)
            attributes = list(attributes) + ["nTSecurityDescriptor"]
        self.connection.search(
            search_base=base,
            search_filter=ldap_filter,
            attributes=attributes,
            controls=controls,
            size_limit=0,
        )
        entries: list[Entry] = []
        for raw in self.connection.response or []:
            if raw.get("type") != "searchResEntry":
                continue
            attrs = {
                key: _text_values(value if isinstance(value, list) else [value])
                for key, value in (raw.get("attributes") or {}).items()
            }
            descriptor = None
            if want_sd and raw["attributes"].get("nTSecurityDescriptor") is not None:
                value = raw["attributes"]["nTSecurityDescriptor"]
                if isinstance(value, (bytes, bytearray)):
                    descriptor = bytes(value)
                elif hasattr(value, "asOctets"):
                    descriptor = value.asOctets()
            entries.append(Entry(dn=raw.get("dn", ""), attributes=attrs, descriptor=descriptor))
        return entries

    def close(self) -> None:
        try:
            self.connection.unbind()
        except Exception:
            pass


def enum_ad(
    connection,
    base_configuration_nc: str | None = None,
    include_all_urls: bool = True,
) -> EnumResult:
    """Enumerate CAS/CES objects, their URL lists, their ACLs and CEP hints.

    ``connection`` implements ``search(base, filter, attributes, want_sd)``.
    """
    result = EnumResult()
    base = "CN=Public Key Services,CN=Services,%s" % (base_configuration_nc or "")
    base = base.rstrip(",")
    services_dn = "CN=Enrollment Services," + base

    try:
        entries = connection.search(
            services_dn,
            "(objectClass=pKIEnrollmentService)",
            ["cn", "name", "dNSHostName", "cACertificate", "certificateTemplates", "msPKI-Enrollment-Servers"],
            want_sd=True,
        )
    except Exception as error:  # live LDAP raises too many shapes to list
        result.errors.append("Enrollment Services search failed: %s" % error)
        entries = []

    for entry in entries:
        attrs = entry.attributes
        service = EnrollmentServiceObject(
            dn=entry.dn,
            name=(attrs.get("name") or attrs.get("cn") or [""])[0],
            dns_host_name=(attrs.get("dNSHostName") or [None])[0],
            templates=attrs.get("certificateTemplates") or [],
        )
        service.servers = decode_enrollment_servers(attrs.get("msPKI-Enrollment-Servers"))
        if entry.descriptor:
            service.aces = parse_aces(entry.descriptor)
            service.writers = writers_for(service.aces)
        hs = attrs.get("cACertificate") or []
        if hs:
            try:
                import base64

                from cryptography import x509

                der = base64.b64decode(hs[0])
                service.ca_subject = x509.load_der_x509_certificate(der).subject.rfc4514_string()
            except Exception:
                service.ca_subject = None
        result.services.append(service)

    if include_all_urls:
        try:
            subtree = connection.search(
                base,
                "(objectClass=*)",
                ["cn", "name", "dNSHostName", "msPKI-Enrollment-Servers", "enrollmentProviders", "displayName"],
                want_sd=False,
            )
        except Exception as error:
            result.errors.append("Public Key Services sweep failed: %s" % error)
            subtree = []
        for entry in subtree:
            for key, values in entry.attributes.items():
                for value in values:
                    if not isinstance(value, str):
                        continue
                    for match in URL_RE.findall(value):
                        url = match.rstrip(".,;)")
                        if not any(marker.lower() in url.lower() for marker in CEP_MARKERS):
                            continue
                        item = (entry.dn, url)
                        if item not in result.cep_urls:
                            result.cep_urls.append(item)
    return result


def format_report(result: EnumResult) -> str:
    lines: list[str] = []
    lines.append("Enrollment services (pKIEnrollmentService): %d" % len(result.services))
    for service in result.services:
        lines.append("")
        lines.append("  %s" % service.name)
        lines.append("    dn: %s" % service.dn)
        lines.append("    dNSHostName: %s" % (service.dns_host_name or "-"))
        lines.append("    CA subject: %s" % (service.ca_subject or "-"))
        lines.append("    published templates (%d): %s" % (len(service.templates), ", ".join(service.templates) or "-"))
        lines.append("    CES endpoints (%d):" % len(service.servers))
        for server in service.servers:
            lines.append("      %s" % server)
        if service.writers:
            lines.append("    can write msPKI-Enrollment-Servers (H15):")
            for trustee, right in service.writers:
                lines.append("      %s  %s" % (trustee, right))
        else:
            lines.append("    can write msPKI-Enrollment-Servers (H15): none found in the DACL (or no SD returned)")
    lines.append("")
    lines.append("CEP URLs found in CN=Public Key Services: %d" % len(result.cep_urls))
    for dn, url in result.cep_urls:
        lines.append("  %s  %s" % (url, dn))
    if result.errors:
        lines.append("")
        for error in result.errors:
            lines.append("ERROR: %s" % error)
    return "\n".join(lines)
