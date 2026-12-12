"""Certificate Policies DER parsing, tested on a certificate built with
cryptography. The parser must not depend on cryptography at runtime."""

import base64

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from oidlink.der import DerError, certificate_bytes, decode_oid, extract_policy_oids

POLICY = "1.3.6.1.4.1.311.21.1"


def _certificate(policies: list[str], ca: bool = False) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "LAB-CA01-CA")])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(0x1000)
        .not_valid_before(__import__("datetime").datetime(2025, 1, 1))
        .not_valid_after(__import__("datetime").datetime(2035, 1, 1))
    )
    if ca:
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    if policies:
        builder = builder.add_extension(
            x509.CertificatePolicies([x509.PolicyInformation(x509.ObjectIdentifier(oid), None) for oid in policies]),
            critical=False,
        )
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def test_certificate_policies_are_extracted():
    der = _certificate([POLICY], ca=True)
    assert extract_policy_oids(der) == [POLICY]


def test_multiple_policies_keep_their_order():
    der = _certificate([POLICY, "1.3.6.1.4.1.311.21.8.1.2"])
    assert extract_policy_oids(der) == [POLICY, "1.3.6.1.4.1.311.21.8.1.2"]


def test_certificate_without_the_extension_returns_empty():
    der = _certificate([])
    assert extract_policy_oids(der) == []


def test_base64_and_pem_inputs_are_accepted():
    der = _certificate([POLICY])
    assert certificate_bytes(base64.b64encode(der).decode()) == der
    pem = (
        "-----BEGIN CERTIFICATE-----\n"
        + base64.encodebytes(der).decode()
        + "-----END CERTIFICATE-----\n"
    )
    assert certificate_bytes(pem) == der


def test_decode_oid_known_value():
    assert decode_oid(bytes.fromhex("2b0601040182371501")) == "1.3.6.1.4.1.311.21.1"


def test_malformed_der_raises():
    with pytest.raises(DerError):
        extract_policy_oids(b"\x30\x82\xff\xff")
