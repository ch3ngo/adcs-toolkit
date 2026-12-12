"""MS-WSTEP request/response and CSR construction."""

from __future__ import annotations

import base64
import re

from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12

from cesmap import codes, csr, wstep
from cesmap.wstep import DENIED, ISSUE, PENDING

from conftest import fault_denied_xml, rstr_issued_xml, rstr_pending_xml


def _token_from_rst(xml: str) -> bytes:
    match = re.search(r'base64binary"[^>]*>([A-Za-z0-9+/=]*)</', xml)
    assert match is not None
    return base64.b64decode(match.group(1))


def test_build_rst_structure():
    der = b"\x30\x03\x02\x01\x00"
    xml, action = wstep.build_rst(der, "https://ca01.lab.local/CA_CES_UsernamePassword/service.svc/CES")
    assert action.endswith("/RST/wstep")
    assert "RequestSecurityToken" in xml
    assert "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue" in xml
    assert "X509v3" in xml
    assert _token_from_rst(xml) == der
    # MS-WSTEP 4.1.1.1 shows a nil RequestID on an issue request.
    assert 'RequestID xsi:nil="true"' in xml


def test_issue_request_carries_generated_csr():
    built = csr.build_csr(common_name="SRV01$", dns_names=["srv01.lab.local"], template_name="Machine")
    xml, _ = wstep.build_rst(built.der, "https://ca01.lab.local/CA_CES_UsernamePassword/service.svc/CES")
    assert _token_from_rst(xml) == built.der

    request = x509.load_der_x509_csr(built.der)
    assert request.is_signature_valid
    extension = request.extensions.get_extension_for_oid(csr.OID_ENROLL_CERTTYPE)
    value = extension.value.value
    # DER SEQUENCE { UTF8String "Machine" }, MS-WCCE 2.2.2.7.7.1
    assert value[0] == 0x30
    assert b"\x0c\x07Machine" in value


def test_csr_upn_and_sid_san():
    built = csr.build_csr(
        upn="administrator@lab.local",
        sid="S-1-5-21-100-200-300-500",
        template_name="User",
    )
    request = x509.load_der_x509_csr(built.der)
    san = request.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    other_names = san.get_values_for_type(x509.OtherName)
    assert len(other_names) == 1
    assert other_names[0].type_id == csr.OID_NT_PRINCIPAL_NAME
    assert other_names[0].value == b"\x0c\x17administrator@lab.local"
    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    assert uris == ["tag:microsoft.com,2022-09-14:sid:S-1-5-21-100-200-300-500"]
    assert "upn:administrator@lab.local" in built.sans


def test_csr_template_oid_extension():
    built = csr.build_csr(template_name="Machine", template_oid="1.3.6.1.4.1.311.21.8.1.2.3.4", template_major=3)
    request = x509.load_der_x509_csr(built.der)
    extension = request.extensions.get_extension_for_oid(csr.OID_CERTIFICATE_TEMPLATE)
    # cryptography parses this Microsoft extension as MSCertificateTemplate.
    assert extension.value.template_id.dotted_string == "1.3.6.1.4.1.311.21.8.1.2.3.4"
    assert extension.value.major_version == 3
    assert extension.value.minor_version == 0


def test_parse_issued(issued_p7):
    result = wstep.parse_rstr(rstr_issued_xml(issued_p7), 200)
    assert result.state == ISSUE
    assert result.issued
    assert len(result.certificate_pems) == 2
    subjects = {
        x509.load_pem_x509_certificate(pem).subject.rfc4514_string()
        for pem in result.certificate_pems
    }
    assert "CN=SRV01.lab.local" in subjects


def test_parse_bare_der_certificate(leaf_material):
    from cryptography.hazmat.primitives import serialization

    _, leaf, _ = leaf_material
    encoded = base64.b64encode(leaf.public_bytes(serialization.Encoding.DER)).decode()
    xml = rstr_issued_xml(b"").replace("</BinarySecurityToken>", encoded + "</BinarySecurityToken>")
    result = wstep.parse_rstr(xml, 200)
    assert result.state == ISSUE
    assert len(result.certificate_pems) == 1


def test_parse_pending():
    result = wstep.parse_rstr(rstr_pending_xml("9876"), 200)
    assert result.state == PENDING
    assert result.request_id == "9876"
    assert result.certificate_pems == []


def test_parse_denied_maps_certsrv_code():
    result = wstep.parse_rstr(fault_denied_xml(0x80094012), 500)
    assert result.state == DENIED
    assert result.error_code == 0x80094012
    assert result.error_name == "CERTSRV_E_TEMPLATE_DENIED"
    assert "0x80094012" in result.summary()
    assert codes.describe(0x80094012).startswith("0x80094012 CERTSRV_E_TEMPLATE_DENIED")


def test_parse_unenrollable_ca_code():
    result = wstep.parse_rstr(fault_denied_xml(0x80094800), 500)
    assert result.error_name == "CERTSRV_E_UNSUPPORTED_CERT_TYPE"
    assert "not published" in codes.describe(0x80094800)


def test_parse_garbage_and_empty():
    assert wstep.parse_rstr("not xml", 200).state == wstep.ERROR
    assert wstep.parse_rstr(rstr_issued_xml(b""), 200).state == wstep.UNKNOWN


def test_write_pfx_roundtrip(issued_p7, leaf_material, tmp_path):
    key, _, _ = leaf_material
    built = csr.CSR(private_key=key, der=b"", pem=b"", common_name="SRV01")
    result = wstep.parse_rstr(rstr_issued_xml(issued_p7), 200)
    path = tmp_path / "srv01.pfx"
    csr.write_pfx(built, result.certificate_pems, str(path), "P@ssw0rd")
    with open(path, "rb") as handle:
        _, certificate, _ = pkcs12.load_key_and_certificates(handle.read(), b"P@ssw0rd")
    assert certificate is not None
    assert certificate.subject.rfc4514_string() == "CN=SRV01.lab.local"
