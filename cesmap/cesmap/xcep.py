"""MS-XCEP GetPolicies: request construction (in soap.py) and response parsing.

Structures follow [MS-XCEP] 3.1.4.1.2.2 (GetPoliciesResponse), 3.1.4.1.3.2
(CA), 3.1.4.1.3.5 (CAURI), 3.1.4.1.3.1 (Attributes), 3.1.4.1.3.20
(PrivateKeyAttributes), 3.1.4.1.3.12 (Extension) and 3.1.4.1.3.23 (Response).

Useful side effect for the research: the policy response is what the client
trusts to decide where to authenticate. ``cAs/cA/uris/cAURI`` gives every CES
URL and its authentication type, so a rogue CEP is only half of the trick: the
policy must point the client at a CES the attacker controls.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable
from xml.etree import ElementTree as ET

NS_XCEP = "http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy"

# [MS-XCEP] 3.1.4.1.3.5, clientAuthentication values.
AUTH_TYPES: dict[int, str] = {
    1: "Anonymous",
    2: "Kerberos",
    4: "UsernamePassword",
    8: "Certificate",
}

# [MS-XCEP] 3.1.4.1.3.1, subjectNameFlags.
SUBJECT_FLAGS: dict[int, str] = {
    0x00000001: "ClientSuppliesSubject",
    0x00000008: "ClientReusesSubjectAndSAN",
    0x00010000: "ClientSuppliesSAN",
    0x00400000: "CAAddsRootDomainDNS",
    0x00800000: "CAAddsUPN",
    0x01000000: "CAAddsObjectGUID",
    0x02000000: "CAAddsUPN",
    0x04000000: "CAAddsEmail",
    0x08000000: "CAAddsDNS",
    0x10000000: "CAAddsDNSAsCN",
    0x20000000: "CAAddsEmailAsSubject",
    0x40000000: "CASetsSubjectFromCN",
    0x80000000: "CASetsSubjectFromDN",
}

# [MS-XCEP] 3.1.4.1.3.1, privateKeyFlags.
PRIVATE_KEY_FLAGS: dict[int, str] = {
    0x00000001: "ArchiveKey",
    0x00000010: "Exportable",
    0x00000020: "ProtectKey",
}

# [MS-XCEP] 3.1.4.1.3.1, generalFlags (the machine-relevant subset).
GENERAL_FLAGS: dict[int, str] = {
    0x00000040: "MachineType",
    0x00000080: "CA",
    0x00000800: "CrossCA",
}

# From MS-CRTD (CT_FLAG_PEND_ALL_REQUESTS) and Certipy's EnrollmentFlag
# table (NO_SECURITY_EXTENSION). The XCEP spec publishes the numeric
# enrollmentFlags but does not restate every bit name.
ENROLLMENT_FLAGS: dict[int, str] = {
    0x00000002: "ManagerApprovalRequired",
    0x00080000: "NoSecurityExtension",
}


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _children(node: ET.Element, name: str) -> list[ET.Element]:
    return [child for child in list(node) if _local(child.tag) == name]


def _child(node: ET.Element | None, name: str) -> ET.Element | None:
    if node is None:
        return None
    found = _children(node, name)
    return found[0] if found else None


def _text(node: ET.Element | None, name: str, default: str | None = None) -> str | None:
    child = _child(node, name)
    if child is None:
        return default
    if child.get("{http://www.w3.org/2001/XMLSchema-instance}nil") in ("true", "1"):
        return default
    if child.text is None or child.text.strip() == "":
        return default
    return child.text.strip()


def _int(node: ET.Element | None, name: str, default: int | None = None) -> int | None:
    raw = _text(node, name)
    if raw is None:
        return default
    try:
        return int(raw, 10)
    except ValueError:
        return default


def _bool(node: ET.Element | None, name: str, default: bool | None = None) -> bool | None:
    raw = _text(node, name)
    if raw is None:
        return default
    return raw.lower() in ("true", "1")


@dataclass
class CAURI:
    client_authentication: int
    uri: str
    priority: int | None = None
    renewal_only: bool | None = None

    @property
    def auth_name(self) -> str:
        return AUTH_TYPES.get(self.client_authentication, "Unknown(%d)" % self.client_authentication)


@dataclass
class CA:
    reference_id: int
    uris: list[CAURI] = field(default_factory=list)
    certificate_der: bytes | None = None
    enroll_permission: bool | None = None

    @property
    def subject(self) -> str | None:
        if not self.certificate_der:
            return None
        try:
            from cryptography import x509

            return x509.load_der_x509_certificate(self.certificate_der).subject.rfc4514_string()
        except Exception:
            return None


@dataclass
class Template:
    common_name: str
    policy_oid_reference: int | None = None
    oid: str | None = None
    ca_references: list[int] = field(default_factory=list)
    enroll: bool | None = None
    auto_enroll: bool | None = None
    validity_seconds: int | None = None
    renewal_seconds: int | None = None
    minimal_key_length: int | None = None
    key_spec: int | None = None
    policy_schema: int | None = None
    private_key_flags: int | None = None
    subject_name_flags: int | None = None
    enrollment_flags: int | None = None
    general_flags: int | None = None
    ra_signatures: int | None = None
    extension_oids: list[str] = field(default_factory=list)


@dataclass
class Policy:
    policy_id: str | None = None
    friendly_name: str | None = None
    next_update_hours: int | None = None
    policies_not_changed: bool | None = None
    templates: list[Template] = field(default_factory=list)
    cas: list[CA] = field(default_factory=list)
    oids: dict[int, str] = field(default_factory=dict)

    def template_by_name(self, name: str) -> Template | None:
        lowered = name.lower()
        for template in self.templates:
            if template.common_name.lower() == lowered:
                return template
        return None

    def all_uris(self) -> Iterable[CAURI]:
        for ca in self.cas:
            for uri in ca.uris:
                yield uri


def _parse_cauri(node: ET.Element) -> CAURI:
    return CAURI(
        client_authentication=_int(node, "clientAuthentication", 0) or 0,
        uri=_text(node, "uri", "") or "",
        priority=_int(node, "priority"),
        renewal_only=_bool(node, "renewalOnly"),
    )


def _parse_ca(node: ET.Element) -> CA:
    ca = CA(reference_id=_int(node, "cAReferenceID", 0) or 0)
    uris = _child(node, "uris")
    for item in _children(uris, "cAURI") if uris is not None else []:
        ca.uris.append(_parse_cauri(item))
    raw_cert = _text(node, "certificate")
    if raw_cert:
        import base64

        try:
            ca.certificate_der = base64.b64decode(raw_cert)
        except Exception:
            ca.certificate_der = None
    ca.enroll_permission = _bool(node, "enrollPermission")
    return ca


def _parse_template(node: ET.Element, oids: dict[int, str]) -> Template:
    attrs = _child(node, "attributes")
    template = Template(
        common_name=_text(attrs, "commonName", "(unnamed)") or "(unnamed)",
        policy_oid_reference=_int(node, "policyOIDReference"),
    )
    c_as = _child(node, "cAs")
    if c_as is not None:
        for ref in _children(c_as, "cAReference"):
            if ref.text and ref.text.strip():
                try:
                    template.ca_references.append(int(ref.text.strip()))
                except ValueError:
                    pass
    permission = _child(attrs, "permission")
    template.enroll = _bool(permission, "enroll")
    template.auto_enroll = _bool(permission, "autoEnroll")
    validity = _child(attrs, "certificateValidity")
    template.validity_seconds = _int(validity, "validityPeriodSeconds")
    template.renewal_seconds = _int(validity, "renewalPeriodSeconds")
    key = _child(attrs, "privateKeyAttributes")
    template.minimal_key_length = _int(key, "minimalKeyLength")
    template.key_spec = _int(key, "keySpec")
    template.policy_schema = _int(attrs, "policySchema")
    template.private_key_flags = _int(attrs, "privateKeyFlags")
    template.subject_name_flags = _int(attrs, "subjectNameFlags")
    template.enrollment_flags = _int(attrs, "enrollmentFlags")
    template.general_flags = _int(attrs, "generalFlags")
    ra = _child(attrs, "rARequirements")
    template.ra_signatures = _int(ra, "rASignatures")
    extensions = _child(attrs, "extensions")
    if extensions is not None:
        for ext in _children(extensions, "extension"):
            ref = _int(ext, "oIDReference")
            if ref is not None:
                template.extension_oids.append(oids.get(ref, "ref:%d" % ref))
    if template.policy_oid_reference is not None:
        template.oid = oids.get(template.policy_oid_reference)
    return template


def parse_get_policies_response(xml_text: str | bytes) -> Policy:
    """Parse a GetPoliciesResponse into a :class:`Policy`.

    Namespace tolerant: the local name is compared, so both the default
    xcep namespace of MS-XCEP 4.1.1.2 and a prefixed document parse.
    """
    if isinstance(xml_text, bytes):
        root = ET.fromstring(xml_text)
    else:
        root = ET.fromstring(xml_text.strip().encode("utf-8"))
    body = _child(root, "Body") or root
    response_root = _child(body, "GetPoliciesResponse")
    if response_root is None:
        raise ValueError("not a GetPoliciesResponse document (no GetPoliciesResponse element)")

    policy = Policy()
    oid_nodes = _child(response_root, "oIDs")
    for oid_node in _children(oid_nodes, "oID") if oid_nodes is not None else []:
        ref = _int(oid_node, "oIDReferenceID")
        value = _text(oid_node, "value")
        if ref is not None and value:
            policy.oids[ref] = value

    response = _child(response_root, "response")
    if response is not None:
        policy.policy_id = _text(response, "policyID")
        policy.friendly_name = _text(response, "policyFriendlyName")
        policy.next_update_hours = _int(response, "nextUpdateHours")
        policy.policies_not_changed = _bool(response, "policiesNotChanged")

    cas = _child(response_root, "cAs")
    for ca_node in _children(cas, "cA") if cas is not None else []:
        policy.cas.append(_parse_ca(ca_node))

    policies = _child(response, "policies") if response is not None else None
    for template_node in _children(policies, "policy") if policies is not None else []:
        policy.templates.append(_parse_template(template_node, policy.oids))
    return policy


def flag_names(value: int | None, table: dict[int, str]) -> str:
    if value is None:
        return "-"
    names = [name for bit, name in table.items() if value & bit]
    unknown = value & ~sum(table)
    if unknown:
        names.append("0x%X" % unknown)
    return ", ".join(names) if names else "0"


def format_report(policy: Policy) -> str:
    """Text report used by ``cesmap policy`` (also the lab evidence format)."""
    lines: list[str] = []
    lines.append("Policy ID:       %s" % (policy.policy_id or "-"))
    lines.append("Friendly name:   %s" % (policy.friendly_name or "-"))
    lines.append("nextUpdateHours: %s" % ("-" if policy.next_update_hours is None else policy.next_update_hours))
    lines.append("policiesNotChanged: %s" % ("-" if policy.policies_not_changed is None else policy.policies_not_changed))
    lines.append("")
    lines.append("CAs (%d):" % len(policy.cas))
    for ca in policy.cas:
        lines.append(
            "  [%d] enrollPermission=%s subject=%s"
            % (ca.reference_id, ca.enroll_permission, ca.subject or "-")
        )
        for uri in ca.uris:
            lines.append(
                "      %-15s priority=%s renewalOnly=%s %s"
                % (uri.auth_name, uri.priority, uri.renewal_only, uri.uri)
            )
    lines.append("")
    lines.append("Templates (%d):" % len(policy.templates))
    for template in policy.templates:
        lines.append("  %s" % template.common_name)
        lines.append(
            "      oid=%s schema=%s enroll=%s autoEnroll=%s raSignatures=%s"
            % (
                template.oid or "-",
                template.policy_schema,
                template.enroll,
                template.auto_enroll,
                template.ra_signatures,
            )
        )
        lines.append(
            "      validity=%ss renewal=%ss minimalKeyLength=%s"
            % (template.validity_seconds, template.renewal_seconds, template.minimal_key_length)
        )
        lines.append(
            "      subjectFlags=[%s] privateKeyFlags=[%s] enrollmentFlags=[%s] generalFlags=[%s]"
            % (
                flag_names(template.subject_name_flags, SUBJECT_FLAGS),
                flag_names(template.private_key_flags, PRIVATE_KEY_FLAGS),
                flag_names(template.enrollment_flags, ENROLLMENT_FLAGS),
                flag_names(template.general_flags, GENERAL_FLAGS),
            )
        )
        if template.extension_oids:
            lines.append("      extensions=%s" % ", ".join(template.extension_oids))
        if template.ca_references:
            lines.append("      caReferences=%s" % template.ca_references)
    return "\n".join(lines)
