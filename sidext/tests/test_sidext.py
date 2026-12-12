"""Reference-vector and behaviour tests for sidext.

The reference vector is the SID extension copied verbatim from a real
enterprise-CA certificate: alice, Request 34, CA01 on 20348.707
(``evidence/02-config/2C/patched-0707/alice.pfx``, lab notes, not published). It is the ground truth the
two forging tools are compared against.
"""

import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding

import sidext

# Real CA-issued extension value (the OCTET STRING content of 1.3.6.1.4.1.311.25.2).
REF_HEX = (
    "3040a03e060a2b060104018237190201a030042e532d"
    "312d352d32312d313131313131313131312d32323232"
    "3232323232322d333333333333333333332d31313033"
)
REF_SID = "S-1-5-21-1111111111-2222222222-3333333333-1103"

# certipy-ext forge -sid S-1-5-...-500 (evidence/03-attacks/esc6/.../forge-sid-admin.pfx, lab notes, not published).
CERTIPY_HEX = (
    "303fa03d060a2b060104018237190201a02f042d532d"
    "312d352d32312d313131313131313131312d32323232"
    "3232323232322d333333333333333333332d353030"
)

# mockksp Invoke-Esc12Demo output before the item 40 fix (bare OCTET STRING,
# binary SID): evidence/03-attacks/esc12/forged-Administrator-1122334455667788.pfx (lab notes, not published).
MOCKKSP_BINARY_HEX = "041c010500000000000515000000c7353a428e6b748455a1aec6f4010000"


def _tlv(tag: int, content: bytes) -> bytes:
    length = len(content)
    if length < 0x80:
        encoded = bytes([length])
    elif length <= 0xFF:
        encoded = bytes([0x81, length])
    else:
        encoded = bytes([0x82, length >> 8, length & 0xFF])
    return bytes([tag]) + encoded + content


def _build_reference(sid: str) -> bytes:
    """Encode the CA's exact structure for a given SID string."""
    oid = bytes.fromhex("060a2b060104018237190201")  # 1.3.6.1.4.1.311.25.2.1
    inner = _tlv(0xA0, _tlv(0x04, sid.encode("ascii")))
    return _tlv(0x30, _tlv(0xA0, oid + inner))


def test_reference_vector_matches_expected_builder():
    assert _build_reference(REF_SID).hex() == REF_HEX


def test_reference_vector_decodes():
    ext = sidext.decode_extension(bytes.fromhex(REF_HEX))

    assert ext.object_oid == sidext.SID_OBJECT_OID
    assert ext.sid == REF_SID
    assert ext.format.startswith("otherName")

    seq = ext.tree[0]
    assert (seq.tag_class, seq.number, seq.constructed) == (0, 16, True)
    ctx = seq.children[0]
    assert (ctx.tag_class, ctx.number, ctx.constructed) == (2, 0, True)
    oid_node, value_node = ctx.children
    assert sidext.decode_oid(oid_node.value) == sidext.SID_OBJECT_OID
    assert (value_node.tag_class, value_node.number) == (2, 0)
    octet = value_node.children[0]
    assert (octet.tag_class, octet.number) == (0, 4)
    assert octet.value.decode() == REF_SID


def test_certipy_forge_encoding_has_the_ca_structure():
    ext = sidext.decode_extension(bytes.fromhex(CERTIPY_HEX))

    assert ext.object_oid == sidext.SID_OBJECT_OID
    assert ext.sid == "S-1-5-21-1111111111-2222222222-3333333333-500"
    # Same tag skeleton as the real CA (only the SID payload, and therefore
    # the outer length, differs).
    assert bytes.fromhex(CERTIPY_HEX)[:1] == bytes.fromhex(REF_HEX)[:1] == b"\x30"
    assert ext.tree[0].tag_name() == "SEQUENCE"
    assert ext.tree[0].children[0].number == 0  # [0] otherName


def test_bare_binary_octet_string_is_rejected_as_ca_format():
    ext = sidext.decode_extension(bytes.fromhex(MOCKKSP_BINARY_HEX))

    assert ext.object_oid is None
    assert "NOT the CA format" in ext.format
    assert ext.sid == "S-1-5-21-1111111111-2222222222-3333333333-500"


def test_compare_identical_is_byte_for_byte_match():
    result = sidext.compare_extensions(
        bytes.fromhex(REF_HEX), bytes.fromhex(REF_HEX)
    )
    assert result.equal is True
    assert "MATCH" in result.render()


def test_compare_same_structure_different_sid_is_not_equal():
    result = sidext.compare_extensions(
        bytes.fromhex(REF_HEX), bytes.fromhex(CERTIPY_HEX)
    )
    assert result.equal is False
    assert result.first_diff is not None
    assert "same otherName/OID structure" in result.render()


def test_compare_correct_vs_bare_binary_reports_encoding_difference():
    result = sidext.compare_extensions(
        bytes.fromhex(REF_HEX), bytes.fromhex(MOCKKSP_BINARY_HEX)
    )
    assert result.equal is False
    assert result.first_diff == 0
    assert "same otherName" not in result.render()


def test_binary_sid_to_string():
    assert (
        sidext.binary_sid_to_string(bytes.fromhex("010500000000000515000000c7353a428e6b748455a1aec6f4010000"))
        == "S-1-5-21-1111111111-2222222222-3333333333-500"
    )
    with pytest.raises(ValueError):
        sidext.binary_sid_to_string(b"\x01\x02")


def test_load_pem_and_der_certificate(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "alice")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier(sidext.SID_EXT_OID), bytes.fromhex(REF_HEX)
            ),
            False,
        )
        .sign(key, hashes.SHA256())
    )

    pem_path = tmp_path / "alice.pem"
    der_path = tmp_path / "alice.der"
    pem_path.write_bytes(cert.public_bytes(Encoding.PEM))
    der_path.write_bytes(cert.public_bytes(Encoding.DER))

    for path in (pem_path, der_path):
        loaded = sidext.load_certificate(str(path))
        assert sidext.get_sid_extension(loaded) == bytes.fromhex(REF_HEX)
        assert sidext.decode_extension(sidext.get_sid_extension(loaded)).sid == REF_SID
