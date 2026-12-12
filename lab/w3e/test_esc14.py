"""Pytest vectors for the ESC14 mapping builders in esc14.py (re-test item 30).

The real-certificate vectors are hand-computed from a lab certificate, not
recomputed with the module. The chosen file is

    evidence/02-config/2C/patched-0707/alice.pfx     (empty password, lab notes, not published)

`evidence/03-attacks/esc14/` (lab notes, not published) holds transcripts only (attack-linux.txt,
config.txt, patched-esc14-scbe-*.log, publicinfo.log, remediation.txt), no
PFX/CRT, so this DC01-issued alice certificate from the same CA
(CN=LAB-CA01-CA,DC=lab,DC=local) is the real lab vector. Its values were taken
from `certutil -dump` and `openssl` on the CA-issued DER:

    issuer   CN=LAB-CA01-CA, DC=lab, DC=local      (certutil order)
    subject  CN=alice, CN=Users, DC=lab, DC=local  (certutil order)
    serial   6800000022a08b5f60555b2465000000000022  (certutil order)
    SKI      2cd8da6b459a2ce32aee51df94f2f0c3a2b205f9
    cert sha1 6bc415df1839f8419e0ce3ddc07014c88c3648c5

Only the third test needs a cert to exist; the rest run offline.
"""

import datetime
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import esc14  # noqa: E402

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

ADCS_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LAB_CERT = os.path.join(
    ADCS_ROOT, "evidence", "02-config", "2C", "patched-0707", "alice.pfx"
)

# Hand-computed from the certificate, not from esc14.mappings().
LAB_ISSUER_ENCODED = "DC=local,DC=lab,CN=LAB-CA01-CA"
LAB_ISSUER_CERTUTIL = "CN=LAB-CA01-CA,DC=lab,DC=local"
LAB_SUBJECT_ENCODED = "DC=local,DC=lab,CN=Users,CN=alice"
LAB_SUBJECT_CERTUTIL = "CN=alice,CN=Users,DC=lab,DC=local"
LAB_SERIAL = "22000000000065245B55605F8BA02200000068"
LAB_SKI = "2CD8DA6B459A2CE32AEE51DF94F2F0C3A2B205F9"
LAB_SHA1_CERT = "6BC415DF1839F8419E0CE3DDC07014C88C3648C5"
LAB_SHA1_SPKI = "53150161823859F150E54178CCBFCABAEF8B5254"


def _self_signed(name, serial):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = name
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )


@pytest.fixture(scope="module")
def lab_cert():
    if not os.path.exists(LAB_CERT):
        pytest.skip(f"lab certificate not present: {LAB_CERT}")
    return esc14.load_cert(LAB_CERT)


def test_kb5014754_documented_example():
    """The exact string from the KB5014754 'Manually map certificates' note.

    Issuer CN=CONTOSO-DC-CA, DC=contoso, DC=com and serial
    2B0000000011AC0000000012 produce
    X509:<I>DC=com,DC=contoso,CN=CONTOSO-DC-CA<SR>1200000000AC11000000002B
    with the serial byte-reversed (not nibble-reversed).
    """
    name = x509.Name(
        [
            x509.RelativeDistinguishedName(
                [x509.NameAttribute(NameOID.DOMAIN_COMPONENT, "com")]
            ),
            x509.RelativeDistinguishedName(
                [x509.NameAttribute(NameOID.DOMAIN_COMPONENT, "contoso")]
            ),
            x509.RelativeDistinguishedName(
                [x509.NameAttribute(NameOID.COMMON_NAME, "CONTOSO-DC-CA")]
            ),
        ]
    )
    cert = _self_signed(name, 0x2B0000000011AC0000000012)
    m = esc14.mappings(cert)
    assert m["issuerserial"] == (
        "X509:<I>DC=com,DC=contoso,CN=CONTOSO-DC-CA"
        "<SR>1200000000AC11000000002B"
    )
    # The tag is <SR>; a bare <S> here is the item 30 defect.
    assert "<SR>" in m["issuerserial"]
    assert m["issuerserial"].count("<S>") == 0


def test_lab_cert_issuer_serial_both_dn_orders(lab_cert):
    m = esc14.mappings(lab_cert)
    assert m["issuerserial"] == (
        f"X509:<I>{LAB_ISSUER_ENCODED}<SR>{LAB_SERIAL}"
    )
    assert m["issuerserial_certutil"] == (
        f"X509:<I>{LAB_ISSUER_CERTUTIL}<SR>{LAB_SERIAL}"
    )
    assert esc14.serial_mapping_hex(lab_cert) == LAB_SERIAL


def test_lab_cert_ski_and_sha1_values(lab_cert):
    m = esc14.mappings(lab_cert)
    assert m["ski"] == f"X509:<SKI>{LAB_SKI}"
    assert esc14.ski_hex(lab_cert) == LAB_SKI
    assert m["sha1cert"] == f"X509:<SHA1-PUKEY>{LAB_SHA1_CERT}"
    assert m["sha1pukey"] == f"X509:<SHA1-PUKEY>{LAB_SHA1_SPKI}"
    # RFC 5280 method 1 on this certificate reproduces its SKI; that is why
    # the old driver's PKCS#1 hash looked like a SKI, not a certificate hash.
    assert m["sha1pukeybits"] == f"X509:<SHA1-PUKEY>{LAB_SKI}"
    assert m["sha1cert"] != m["ski"]


def test_lab_cert_weak_forms(lab_cert):
    m = esc14.mappings(lab_cert)
    assert m["issuersubject"] == (
        f"X509:<I>{LAB_ISSUER_ENCODED}<S>{LAB_SUBJECT_ENCODED}"
    )
    assert m["issuersubject_certutil"] == (
        f"X509:<I>{LAB_ISSUER_CERTUTIL}<S>{LAB_SUBJECT_CERTUTIL}"
    )
    assert m["subjectonly"] == f"X509:<S>{LAB_SUBJECT_ENCODED}"
    assert m["subjectonly_certutil"] == f"X509:<S>{LAB_SUBJECT_CERTUTIL}"
    # alice.pfx carries a UPN otherName, no RFC822 SAN: the form must be empty
    # so the driver skips it instead of writing "X509:<RFC822>".
    assert m["rfc822"] == ""


def test_rfc822_uses_the_san_email():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mail")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.RFC822Name("alice@lab.local")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    assert esc14.mappings(cert)["rfc822"] == "X509:<RFC822>alice@lab.local"


def test_serial_sign_pad_is_kept_and_reversed():
    """A serial with the high bit set keeps its DER sign pad, then reverses."""
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pad")])
    cert = _self_signed(name, 0x80)
    assert esc14.serial_der_bytes(cert) == b"\x00\x80"
    assert esc14.serial_mapping_hex(cert) == "8000"


def test_dn_helpers_do_not_alias_each_other():
    name = x509.Name(
        [
            x509.RelativeDistinguishedName(
                [x509.NameAttribute(NameOID.DOMAIN_COMPONENT, "lab")]
            ),
            x509.RelativeDistinguishedName(
                [x509.NameAttribute(NameOID.COMMON_NAME, "a,b")]
            ),
        ]
    )
    assert esc14.dn_encoded(name) == "DC=lab,CN=a\\,b"
    assert esc14.dn_certutil(name) == "CN=a\\,b,DC=lab"


def test_every_declared_form_is_built():
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")])
    cert = _self_signed(name, 1)
    built = esc14.mappings(cert)
    assert set(built) == set(esc14.ALL_FORMS)
    assert set(esc14.STRONG_FORMS) | set(esc14.WEAK_FORMS) == set(esc14.ALL_FORMS)
