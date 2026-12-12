from __future__ import annotations

from pathlib import Path

import pytest

from certlog.certs import parse_certificate
from certlog.sid import encode_sid

from helpers import certificate_der, load_document

ALICE_SID = "S-1-5-21-1111111111-2222222222-3333333333-1105"


@pytest.fixture(scope="module")
def vulnerable_document(fixtures_dir: Path) -> dict:
    return load_document(fixtures_dir / "vulnerable.json")


def test_esc1_certificate(vulnerable_document: dict) -> None:
    cert = parse_certificate(certificate_der(vulnerable_document, 1))
    assert "CN=alice" in cert.subject
    assert cert.serial_hex == "1A2B3C4D5E6F708192A3B4C5D6E7F801"
    assert cert.sid_present is True
    assert cert.sid == ALICE_SID
    assert set(cert.san_values) == {
        "administrator@lab.local",
        "dc01.lab.local",
        "tag:microsoft.com,2022-09-14:sid:" + ALICE_SID,
    }
    forms = {entry.form for entry in cert.sans}
    assert forms == {"upn", "dns", "uri"}
    uri = next(entry for entry in cert.sans if entry.form == "uri")
    assert uri.sid == ALICE_SID
    assert cert.eku_names == ["clientAuth", "microsoftSmartcardLogon"]
    assert cert.policies == ["1.3.6.1.4.1.311.21.8.1.1"]
    assert cert.cdp and cert.cdp[0].startswith("ldap:///CN=LAB-CA01-CA")
    assert len(cert.aia) == 2
    assert cert.is_ca is False
    assert cert.basic_constraints_present is True
    assert len(cert.thumbprint_sha1) == 40
    assert len(cert.fingerprint_sha256) == 64


def test_certificate_without_sid_extension(vulnerable_document: dict) -> None:
    cert = parse_certificate(certificate_der(vulnerable_document, 2))
    assert cert.sid_present is False
    assert cert.sid is None
    assert cert.upn_sans == ["bob@lab.local"]


def test_ca_true_certificate(vulnerable_document: dict) -> None:
    cert = parse_certificate(certificate_der(vulnerable_document, 4))
    assert cert.is_ca is True
    assert cert.path_length is None
    assert cert.sans == []
    assert cert.sid == "S-1-5-21-1111111111-2222222222-3333333333-1108"


def test_every_san_name_form(vulnerable_document: dict) -> None:
    cert = parse_certificate(certificate_der(vulnerable_document, 5))
    forms = {entry.form for entry in cert.sans}
    assert forms == {"upn", "dns", "email", "ip", "dirname", "registered_id", "uri"}
    assert "10.0.0.50" in cert.san_values
    assert "CN=erin" in cert.san_values
    assert "1.3.6.1.4.1.311.21.1" in cert.san_values
    assert cert.sid_url_sans == ["tag:microsoft.com,2022-09-14:sid:S-1-5-21-1111111111-2222222222-3333333333-1109"]


def test_der_sid_extension_without_octet_string_wrapper() -> None:
    """Some encoders write the SID bytes directly; the parser must accept it."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID, ObjectIdentifier

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "direct-sid")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(0x1234)
        .not_valid_before(__import__("datetime").datetime(2026, 1, 1))
        .not_valid_after(__import__("datetime").datetime(2027, 1, 1))
        .add_extension(
            x509.UnrecognizedExtension(
                ObjectIdentifier("1.3.6.1.4.1.311.25.2"), encode_sid(ALICE_SID)
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    from cryptography.hazmat.primitives import serialization

    parsed = parse_certificate(cert.public_bytes(serialization.Encoding.DER))
    assert parsed.sid_present is True
    assert parsed.sid == ALICE_SID


def test_invalid_der_raises() -> None:
    with pytest.raises(ValueError):
        parse_certificate(b"not a certificate")
