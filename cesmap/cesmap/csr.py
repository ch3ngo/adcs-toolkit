"""PKCS#10 construction for MS-WSTEP enrollment.

The request format is [MS-WCCE] 2.2.2.6.1 (PKCS #10), referenced by
[MS-WSTEP] 3.1.4.1.3.3 for the wsse:BinarySecurityToken payload.

The two Microsoft request extensions used here:

* ``szOID_ENROLL_CERTTYPE`` 1.3.6.1.4.1.311.20.2, "Certificate Template
  Name", DER ``SEQUENCE { UTF8String }`` holding the template ``cn``
  ([MS-WCCE] 2.2.2.7.7.1). This is the name the CA resolves.
* ``szOID_CERTIFICATE_TEMPLATE`` 1.3.6.1.4.1.311.21.7, DER
  ``SEQUENCE { templateID OBJECT IDENTIFIER, templateMajorVersion INTEGER,
  templateMinorVersion INTEGER }`` ([MS-WCCE] 2.2.2.7.7.2). Optional, and
  only sendable when the template OID is known (the CEP policy response
  publishes it per template, see xcep.Template.oid).

SAN shapes:

* UPN: ``otherName`` with ``szOID_NT_PRINCIPAL_NAME``
  1.3.6.1.4.1.311.20.2.3 and a UTF8String value, the same shape Certipy
  uses for ESC1 ``-upn``.
* SID: KB5014754 strong mapping accepts a SID URL SAN
  ``tag:microsoft.com,2022-09-14:sid:S-1-5-...``. Newer CAs prefer it when
  the template allows enrollee-supplied SAN. The old security extension
  1.3.6.1.4.1.311.25.2 is a CA-side request attribute only and is not sent
  here (the CA copies the requester objectSid itself unless the template
  sets CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ObjectIdentifier

OID_ENROLL_CERTTYPE = ObjectIdentifier("1.3.6.1.4.1.311.20.2")
OID_CERTIFICATE_TEMPLATE = ObjectIdentifier("1.3.6.1.4.1.311.21.7")
OID_NT_PRINCIPAL_NAME = ObjectIdentifier("1.3.6.1.4.1.311.20.2.3")

SID_URL_PREFIX = "tag:microsoft.com,2022-09-14:sid:"


@dataclass
class CSR:
    private_key: object
    der: bytes
    pem: bytes
    common_name: str | None = None
    sans: list[str] = field(default_factory=list)


def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _der(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def der_utf8(value: str) -> bytes:
    return _der(0x0C, value.encode("utf-8"))


def der_sequence(*items: bytes) -> bytes:
    return _der(0x30, b"".join(items))


def der_integer(value: int) -> bytes:
    if value == 0:
        body = b"\x00"
    else:
        body = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if body[0] & 0x80:
            body = b"\x00" + body
    return _der(0x02, body)


def der_oid(dotted: str) -> bytes:
    parts = [int(part) for part in dotted.split(".")]
    body = bytes([parts[0] * 40 + parts[1]])
    for part in parts[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.append((part & 0x7F) | 0x80)
            part >>= 7
        body += bytes(reversed(chunk))
    return _der(0x06, body)


def template_name_extension(template_name: str) -> x509.UnrecognizedExtension:
    """szOID_ENROLL_CERTTYPE: DER SEQUENCE { UTF8String name }."""
    value = der_sequence(der_utf8(template_name))
    return x509.UnrecognizedExtension(OID_ENROLL_CERTTYPE, value)


def template_oid_extension(template_oid: str, major: int = 0, minor: int = 0) -> x509.UnrecognizedExtension:
    """szOID_CERTIFICATE_TEMPLATE: DER SEQUENCE { OID, INTEGER, INTEGER }."""
    value = der_sequence(der_oid(template_oid), der_integer(major), der_integer(minor))
    return x509.UnrecognizedExtension(OID_CERTIFICATE_TEMPLATE, value)


def build_csr(
    common_name: str | None = None,
    dns_names: list[str] | None = None,
    upn: str | None = None,
    sid: str | None = None,
    template_name: str | None = None,
    template_oid: str | None = None,
    template_major: int = 0,
    template_minor: int = 0,
    key_size: int = 2048,
    hash_algorithm: hashes.HashAlgorithm | None = None,
) -> CSR:
    """Build a key and a PKCS#10 request with the Microsoft extensions.

    ``common_name`` goes into the subject; when omitted the subject is empty
    and the CA fills it from the requestor object, which is what the built-in
    Machine/DomainController templates expect.
    """
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    subject = x509.Name([])
    if common_name:
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])

    sans = list(dns_names or [])
    other_names: list[x509.GeneralName] = []
    if upn:
        other_names.append(x509.OtherName(OID_NT_PRINCIPAL_NAME, der_utf8(upn)))
        sans.append("upn:%s" % upn)
    if sid:
        other_names.append(x509.UniformResourceIdentifier(SID_URL_PREFIX + sid))
        sans.append("sid:%s" % sid)

    builder = x509.CertificateSigningRequestBuilder().subject_name(subject)
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(name) for name in (dns_names or [])] + other_names
            ),
            critical=False,
        )
    if template_name:
        builder = builder.add_extension(template_name_extension(template_name), critical=False)
    if template_oid:
        builder = builder.add_extension(
            template_oid_extension(template_oid, template_major, template_minor), critical=False
        )
    algorithm = hash_algorithm or hashes.SHA256()
    request = builder.sign(key, algorithm)
    return CSR(
        private_key=key,
        der=request.public_bytes(serialization.Encoding.DER),
        pem=request.public_bytes(serialization.Encoding.PEM),
        common_name=common_name,
        sans=sans,
    )


def write_pfx(csr: CSR, certificate_pems: list[bytes], path: str, password: str | None = None) -> str:
    """Write the issued leaf plus chain to a PKCS#12 file.

    ``certificate_pems`` comes from the WSTEP response. Windows sends the leaf
    first, but a PKCS#7 can order the set differently, so the leaf is chosen by
    matching the public key and everything else becomes the chain.
    """
    from cryptography.hazmat.primitives.serialization import (
        BestAvailableEncryption,
        Encoding,
        NoEncryption,
        PublicFormat,
        pkcs12,
    )

    if not certificate_pems:
        raise ValueError("no certificate to write")
    certificates = [x509.load_pem_x509_certificate(pem) for pem in certificate_pems]
    wanted = csr.private_key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    leaf = None
    chain: list[x509.Certificate] = []
    for certificate in certificates:
        if certificate.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo) == wanted:
            leaf = certificate
        else:
            chain.append(certificate)
    if leaf is None:
        raise ValueError("no certificate in the response matches the private key")
    encryption = BestAvailableEncryption(password.encode()) if password else NoEncryption()
    blob = pkcs12.serialize_key_and_certificates(
        name=(csr.common_name or "cesmap").encode(),
        key=csr.private_key,
        cert=leaf,
        cas=chain or None,
        encryption_algorithm=encryption,
    )
    with open(path, "wb") as handle:
        handle.write(blob)
    return path
