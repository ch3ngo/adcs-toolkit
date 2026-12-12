"""MS-XCEP request structure and response parsing (fixtures built from the spec)."""

from __future__ import annotations

from xml.etree import ElementTree as ET

from cesmap.soap import (
    ACTION_GET_POLICIES,
    NS_WSA,
    NS_XCEP,
    build_get_policies,
    soap_content_type,
)
from cesmap.xcep import AUTH_TYPES, parse_get_policies_response


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def test_get_policies_request_structure():
    url = "https://ca01.lab.local/ADPolicyProvider_CEP_Kerberos/service.svc/CEP"
    xml, action = build_get_policies(url, message_id="urn:uuid:5fb5f6fd-4709-414b-8afa-0c05f6686d1c")
    assert action == ACTION_GET_POLICIES
    root = ET.fromstring(xml)

    assert root.tag == "{%s}Envelope" % "http://www.w3.org/2003/05/soap-envelope"
    header = root.find("{%s}Header" % "http://www.w3.org/2003/05/soap-envelope")
    assert header is not None
    action_node = header.find("{%s}Action" % NS_WSA)
    assert action_node is not None and action_node.text == ACTION_GET_POLICIES
    assert action_node.get("{%s}mustUnderstand" % "http://www.w3.org/2003/05/soap-envelope") == "1"
    assert header.find("{%s}To" % NS_WSA).text == url
    assert header.find("{%s}MessageID" % NS_WSA).text == "urn:uuid:5fb5f6fd-4709-414b-8afa-0c05f6686d1c"
    assert header.find("{%s}ReplyTo" % NS_WSA).find("{%s}Address" % NS_WSA).text.endswith("/anonymous")

    body = root.find("{%s}Body" % "http://www.w3.org/2003/05/soap-envelope")
    get_policies = [child for child in body if _local(child.tag) == "GetPolicies"][0]
    assert get_policies.tag == "{%s}GetPolicies" % NS_XCEP
    client = get_policies.find("{%s}client" % NS_XCEP)
    assert client is not None
    assert client.find("{%s}lastUpdate" % NS_XCEP).text == "0001-01-01T00:00:00"
    language = client.find("{%s}preferredLanguage" % NS_XCEP)
    assert language is not None
    assert language.get("{http://www.w3.org/2001/XMLSchema-instance}nil") == "true"
    request_filter = get_policies.find("{%s}requestFilter" % NS_XCEP)
    assert request_filter is not None
    assert request_filter.get("{http://www.w3.org/2001/XMLSchema-instance}nil") == "true"


def test_get_policies_request_wsse_token():
    xml, _ = build_get_policies(
        "https://ca01.lab.local/ADPolicyProvider_CEP_UsernamePassword/service.svc/CEP",
        username="lab\\alice",
        password="P@ssw0rd",
        last_update="2026-11-30T10:00:00",
    )
    root = ET.fromstring(xml)
    text = ET.tostring(root, encoding="unicode")
    assert "UsernameToken" in text
    assert "lab\\alice" in text
    assert "2026-11-30T10:00:00" in text
    assert soap_content_type(ACTION_GET_POLICIES).startswith("application/soap+xml")
    assert ACTION_GET_POLICIES in soap_content_type(ACTION_GET_POLICIES)


def test_parse_response(policies_xml):
    policy = parse_get_policies_response(policies_xml)
    assert policy.policy_id == "{083C7011-1D0A-4855-885D-AC945184658C}"
    assert policy.friendly_name == "Contoso Enrollment Policy"
    assert policy.next_update_hours == 8
    assert policy.policies_not_changed is None
    assert len(policy.templates) == 2
    assert len(policy.cas) == 2

    machine = policy.template_by_name("Machine")
    assert machine is not None
    assert machine.oid == "1.3.6.1.4.1.311.21.8.1.2.3.4"
    assert machine.enroll is True
    assert machine.auto_enroll is True
    assert machine.validity_seconds == 31536000
    assert machine.renewal_seconds == 3628800
    assert machine.minimal_key_length == 2048
    assert machine.private_key_flags == 16
    assert machine.subject_name_flags == 0x10000000
    assert machine.enrollment_flags == 32
    assert machine.general_flags == 64
    assert machine.ca_references == [0, 1]
    assert machine.extension_oids == ["1.3.6.1.5.5.7.3.2"]

    user = policy.template_by_name("User")
    assert user is not None
    assert user.enroll is False
    assert user.ra_signatures == 1
    assert user.oid == "1.3.6.1.4.1.311.21.8.5.6.7.8"

    first_ca = policy.cas[0]
    assert first_ca.reference_id == 0
    assert first_ca.enroll_permission is True
    assert first_ca.certificate_der is not None
    assert "LAB-CA01-CA" in (first_ca.subject or "")
    assert [uri.auth_name for uri in first_ca.uris] == ["Kerberos", "UsernamePassword", "Certificate"]
    assert first_ca.uris[0].priority == 1
    assert first_ca.uris[2].renewal_only is True
    assert first_ca.uris[1].uri.endswith("_CES_UsernamePassword/service.svc/CES")
    assert policy.cas[1].enroll_permission is False

    assert AUTH_TYPES[4] == "UsernamePassword"
    assert [uri.uri for uri in policy.all_uris()][3].startswith("http://srv01")


def test_parse_response_rejects_other_documents():
    import pytest

    with pytest.raises(ValueError):
        parse_get_policies_response("<GetPoliciesResponse/>")
    with pytest.raises(ValueError):
        parse_get_policies_response("<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope'><s:Body/></s:Envelope>")
