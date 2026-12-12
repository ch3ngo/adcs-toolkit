"""Fixtures: synthetic SOAP documents built from the specs, certificates, NTLM blobs."""

from __future__ import annotations

import base64
import os
import struct
import sys
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.hazmat.primitives.serialization import pkcs7  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402
from impacket.ldap import ldaptypes  # noqa: E402
from impacket.uuid import string_to_bin  # noqa: E402


# --------------------------------------------------------------------------
# Certificates
# --------------------------------------------------------------------------

@pytest.fixture(scope="session")
def ca_material():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "LAB-CA01-CA")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, certificate


@pytest.fixture(scope="session")
def leaf_material(ca_material):
    ca_key, ca_cert = ca_material
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SRV01.lab.local")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("SRV01.lab.local")]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    return key, certificate, ca_cert


def pkcs7_certs_only(leaf, ca, leaf_key) -> bytes:
    """Certs-only PKCS#7 the way a CES returns the issued chain."""
    return (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(b"")
        .add_signer(leaf, leaf_key, hashes.SHA256())
        .add_certificate(ca)
        .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary, pkcs7.PKCS7Options.NoCapabilities])
    )


@pytest.fixture
def issued_p7(leaf_material):
    key, leaf, ca = leaf_material
    return pkcs7_certs_only(leaf, ca, key)


# --------------------------------------------------------------------------
# MS-XCEP documents
# --------------------------------------------------------------------------

def get_policies_response_xml(ca_cert_der: bytes, with_extra_ca: bool = True) -> str:
    """A GetPoliciesResponse modelled on MS-XCEP 4.1.1.2.

    Two CAs (each with Kerberos, UsernamePassword and Certificate URIs), two
    templates (Machine and User), the OID table that resolves the template
    OIDs, and one template that is not enrollable.
    """
    cert_b64 = base64.b64encode(ca_cert_der).decode()
    return f'''<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://www.w3.org/2005/08/addressing">
  <s:Header>
    <a:Action s:mustUnderstand="1">http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy/IPolicy/GetPoliciesResponse</a:Action>
  </s:Header>
  <s:Body xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
          xmlns:xsd="http://www.w3.org/2001/XMLSchema">
    <GetPoliciesResponse xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy">
      <response>
        <policyID>{{083C7011-1D0A-4855-885D-AC945184658C}}</policyID>
        <policyFriendlyName>Contoso Enrollment Policy</policyFriendlyName>
        <nextUpdateHours>8</nextUpdateHours>
        <policiesNotChanged xsi:nil="true"/>
        <policies>
          <policy>
            <policyOIDReference>9</policyOIDReference>
            <cAs><cAReference>0</cAReference><cAReference>1</cAReference></cAs>
            <attributes>
              <commonName>Machine</commonName>
              <policySchema>3</policySchema>
              <certificateValidity>
                <validityPeriodSeconds>31536000</validityPeriodSeconds>
                <renewalPeriodSeconds>3628800</renewalPeriodSeconds>
              </certificateValidity>
              <permission><enroll>true</enroll><autoEnroll>true</autoEnroll></permission>
              <privateKeyAttributes>
                <minimalKeyLength>2048</minimalKeyLength>
                <keySpec>1</keySpec>
                <keyUsageProperty xsi:nil="true"/>
                <permissions xsi:nil="true"/>
                <algorithmOIDReference xsi:nil="true"/>
                <cryptoProviders>
                  <provider>Microsoft Enhanced Cryptographic Provider v1.0</provider>
                </cryptoProviders>
              </privateKeyAttributes>
              <revision><majorRevision>3</majorRevision><minorRevision>1</minorRevision></revision>
              <supersededPolicies xsi:nil="true"/>
              <privateKeyFlags>16</privateKeyFlags>
              <subjectNameFlags>268435456</subjectNameFlags>
              <enrollmentFlags>32</enrollmentFlags>
              <generalFlags>64</generalFlags>
              <hashAlgorithmOIDReference>12</hashAlgorithmOIDReference>
              <rARequirements xsi:nil="true"/>
              <keyArchivalAttributes xsi:nil="true"/>
              <extensions>
                <extension>
                  <oIDReference>7</oIDReference>
                  <critical>false</critical>
                  <value>AwIFoA==</value>
                </extension>
              </extensions>
            </attributes>
          </policy>
          <policy>
            <policyOIDReference>10</policyOIDReference>
            <cAs><cAReference>0</cAReference></cAs>
            <attributes>
              <commonName>User</commonName>
              <policySchema>1</policySchema>
              <certificateValidity>
                <validityPeriodSeconds>31536000</validityPeriodSeconds>
                <renewalPeriodSeconds>3628800</renewalPeriodSeconds>
              </certificateValidity>
              <permission><enroll>false</enroll><autoEnroll>false</autoEnroll></permission>
              <privateKeyAttributes>
                <minimalKeyLength>2048</minimalKeyLength>
                <keySpec>1</keySpec>
              </privateKeyAttributes>
              <revision><majorRevision>1</majorRevision><minorRevision>0</minorRevision></revision>
              <rARequirements>
                <rASignatures>1</rASignatures>
                <rAEKUs xsi:nil="true"/>
                <rAPolicies xsi:nil="true"/>
              </rARequirements>
            </attributes>
          </policy>
        </policies>
      </response>
      <cAs>
        <cA>
          <uris>
            <cAURI>
              <clientAuthentication>2</clientAuthentication>
              <uri>https://ca01.lab.local/LAB-CA01-CA_CES_Kerberos/service.svc/CES</uri>
              <priority>1</priority>
              <renewalOnly>false</renewalOnly>
            </cAURI>
            <cAURI>
              <clientAuthentication>4</clientAuthentication>
              <uri>https://ca01.lab.local/LAB-CA01-CA_CES_UsernamePassword/service.svc/CES</uri>
              <priority>2</priority>
              <renewalOnly>false</renewalOnly>
            </cAURI>
            <cAURI>
              <clientAuthentication>8</clientAuthentication>
              <uri>https://ca01.lab.local/LAB-CA01-CA_CES_Certificate/service.svc/CES</uri>
              <priority>3</priority>
              <renewalOnly>true</renewalOnly>
            </cAURI>
          </uris>
          <certificate>{cert_b64}</certificate>
          <enrollPermission>true</enrollPermission>
          <cAReferenceID>0</cAReferenceID>
        </cA>
        <cA>
          <uris>
            <cAURI>
              <clientAuthentication>4</clientAuthentication>
              <uri>http://srv01.lab.local/LAB-CA01-CA_CES_UsernamePassword/service.svc/CES</uri>
              <priority>10</priority>
              <renewalOnly>false</renewalOnly>
            </cAURI>
          </uris>
          <certificate>{cert_b64}</certificate>
          <enrollPermission>false</enrollPermission>
          <cAReferenceID>1</cAReferenceID>
        </cA>
      </cAs>
      <oIDs>
        <oID><value>1.3.6.1.4.1.311.21.8.1.2.3.4</value><group>1</group><oIDReferenceID>9</oIDReferenceID><defaultName>Machine</defaultName></oID>
        <oID><value>1.3.6.1.4.1.311.21.8.5.6.7.8</value><group>1</group><oIDReferenceID>10</oIDReferenceID><defaultName>User</defaultName></oID>
        <oID><value>1.3.6.1.4.1.311.20.2</value><group>6</group><oIDReferenceID>5</oIDReferenceID><defaultName>Certificate Template Name</defaultName></oID>
        <oID><value>2.5.29.37</value><group>6</group><oIDReferenceID>6</oIDReferenceID><defaultName>Enhanced Key Usage</defaultName></oID>
        <oID><value>1.3.6.1.5.5.7.3.2</value><group>6</group><oIDReferenceID>7</oIDReferenceID><defaultName>Client Authentication</defaultName></oID>
        <oID><value>1.2.840.113549.1.1.11</value><group>2</group><oIDReferenceID>12</oIDReferenceID><defaultName>sha256RSA</defaultName></oID>
      </oIDs>
    </GetPoliciesResponse>
  </s:Body>
</s:Envelope>'''


@pytest.fixture
def policies_xml(ca_material):
    return get_policies_response_xml(ca_material[1].public_bytes(serialization.Encoding.DER))


# --------------------------------------------------------------------------
# MS-WSTEP documents
# --------------------------------------------------------------------------

def rstr_issued_xml(p7_der: bytes) -> str:
    token = base64.b64encode(p7_der).decode()
    return f'''<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://www.w3.org/2005/08/addressing">
  <s:Header>
    <a:Action s:mustUnderstand="1">http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RSTRC/wstep</a:Action>
    <a:RelatesTo>urn:uuid:b5d1a601-5091-4a7d-b34b-5204c18b5919</a:RelatesTo>
  </s:Header>
  <s:Body>
    <RequestSecurityTokenResponseCollection xmlns="http://docs.oasis-open.org/ws-sx/ws-trust/200512">
      <RequestSecurityTokenResponse>
        <TokenType>http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3</TokenType>
        <DispositionMessage xml:lang="en-US" xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollment">Issued</DispositionMessage>
        <BinarySecurityToken ValueType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd#PKCS7"
            EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd#base64binary"
            xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">{token}</BinarySecurityToken>
        <RequestID xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollment">42</RequestID>
      </RequestSecurityTokenResponse>
    </RequestSecurityTokenResponseCollection>
  </s:Body>
</s:Envelope>'''


def rstr_pending_xml(request_id: str = "1234") -> str:
    return f'''<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <RequestSecurityTokenResponseCollection xmlns="http://docs.oasis-open.org/ws-sx/ws-trust/200512">
      <RequestSecurityTokenResponse>
        <TokenType>http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3</TokenType>
        <DispositionMessage xml:lang="en-US" xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollment">Pending</DispositionMessage>
        <RequestID xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollment">{request_id}</RequestID>
      </RequestSecurityTokenResponse>
    </RequestSecurityTokenResponseCollection>
  </s:Body>
</s:Envelope>'''


def fault_denied_xml(code: int = 0x80094012) -> str:
    return f'''<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <s:Fault>
      <s:Code><s:Value>s:Receiver</s:Value></s:Code>
      <s:Reason><s:Text xml:lang="en-US">The permissions on the certificate template do not allow the current user to enroll for this type of certificate. 0x{code:08X} (CERTSRV_E_TEMPLATE_DENIED)</s:Text></s:Reason>
      <s:Detail><faultstring>0x{code:08X} (CERTSRV_E_TEMPLATE_DENIED)</faultstring></s:Detail>
    </s:Fault>
  </s:Body>
</s:Envelope>'''


# --------------------------------------------------------------------------
# NTLM canned exchange
# --------------------------------------------------------------------------

def _nt_hash(password: str) -> bytes:
    import hashlib

    return hashlib.new("md4", password.encode("utf-16-le")).digest()


def build_type3(user: str, domain: str, password: str, server_challenge: bytes, workstation: str = "WS01") -> bytes:
    """A valid NTLMv2 Type 3 message (no signature validation is performed)."""
    import hashlib
    import hmac
    import time as _time

    nt_hash = _nt_hash(password)
    response_key = hmac.new(nt_hash, (user.upper() + domain).encode("utf-16-le"), hashlib.md5).digest()
    timestamp = struct.pack("<Q", int(_time.time() * 10_000_000) + 116444736000000000)
    client_challenge = b"\x11" * 8
    av_pairs = struct.pack("<HH", 2, len(domain.encode("utf-16-le"))) + domain.encode("utf-16-le")
    av_pairs += struct.pack("<HH", 1, len(workstation.encode("utf-16-le"))) + workstation.encode("utf-16-le")
    av_pairs += struct.pack("<HH", 7, 8) + timestamp
    av_pairs += struct.pack("<HH", 0, 0)
    blob = b"\x01\x01\x00\x00" + b"\x00" * 4 + timestamp + client_challenge + b"\x00" * 4 + av_pairs + b"\x00" * 4
    proof = hmac.new(response_key, server_challenge + blob, hashlib.md5).digest()
    nt_response = proof + blob
    lm_response = b"\x00" * 24

    domain_b = domain.encode("utf-16-le")
    user_b = user.encode("utf-16-le")
    ws_b = workstation.encode("utf-16-le")
    session_key = b""

    offset = 64
    layout = []
    payload = b""
    for value in (lm_response, nt_response, domain_b, user_b, ws_b, session_key):
        layout.append((len(value), offset + len(payload)))
        payload += value

    header = b"NTLMSSP\x00" + struct.pack("<I", 3)
    for length, position in layout:
        header += struct.pack("<HHI", length, length, position)
    header += struct.pack("<I", 0x00008201)
    assert len(header) == 64
    return header + payload


@pytest.fixture
def ntlm_exchange():
    challenge = b"\xaa" * 8
    type1 = b"NTLMSSP\x00" + struct.pack("<I", 1) + struct.pack("<I", 0x00008201) + b"\x00" * 16
    type3 = build_type3("alice", "LAB", "P@ssw0rd", challenge)
    return {"challenge": challenge, "type1": type1, "type3": type3}


# --------------------------------------------------------------------------
# Security descriptor with an attribute write ACE
# --------------------------------------------------------------------------

def _sid(value: str):
    built = ldaptypes.LDAP_SID()
    built.fromCanonical(value)
    return built


def _object_ace(trustee: str, mask: int, guid: str):
    ace = ldaptypes.ACE()
    ace["AceType"] = 0x05
    ace["AceFlags"] = 0x00
    body = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE()
    body["Mask"] = ldaptypes.ACCESS_MASK()
    body["Mask"]["Mask"] = mask
    body["Flags"] = 0x01
    body["ObjectType"] = string_to_bin(guid)
    body["InheritedObjectType"] = b""
    body["Sid"] = _sid(trustee)
    ace["Ace"] = body
    return ace


def _basic_ace(trustee: str, mask: int, ace_type: int = 0x00):
    ace = ldaptypes.ACE()
    ace["AceType"] = ace_type
    ace["AceFlags"] = 0x00
    body = ldaptypes.ACCESS_ALLOWED_ACE()
    body["Mask"] = ldaptypes.ACCESS_MASK()
    body["Mask"]["Mask"] = mask
    body["Sid"] = _sid(trustee)
    ace["Ace"] = body
    return ace


def build_sd(aces) -> bytes:
    descriptor = ldaptypes.SR_SECURITY_DESCRIPTOR()
    descriptor["Revision"] = b"\x01"
    descriptor["Sbz1"] = b"\x00"
    descriptor["Control"] = 0x8004
    descriptor["OwnerSid"] = _sid("S-1-5-18")
    descriptor["GroupSid"] = _sid("S-1-5-18")
    sacl = ldaptypes.ACL()
    sacl["AclRevision"] = 2
    sacl["Sbz1"] = 0
    sacl["Sbz2"] = 0
    sacl.aces = []
    descriptor["Sacl"] = sacl
    dacl = ldaptypes.ACL()
    dacl["AclRevision"] = 2
    dacl["Sbz1"] = 0
    dacl["Sbz2"] = 0
    dacl.aces = list(aces)
    descriptor["Dacl"] = dacl
    return descriptor.getData()


ATTRIBUTE_GUID = "f22bd38f-a1d0-4832-8b28-0331438886a6"
ALICE = "S-1-5-21-100-200-300-1105"
BOB = "S-1-5-21-100-200-300-1106"
ENTERPRISE_ADMINS = "S-1-5-21-100-200-300-519"


@pytest.fixture
def enrollment_service_sd() -> bytes:
    return build_sd(
        [
            _basic_ace(ENTERPRISE_ADMINS, 0x000F01FF),
            _object_ace(ALICE, 0x00000020, ATTRIBUTE_GUID),
            _basic_ace(BOB, 0x00000020),
        ]
    )
