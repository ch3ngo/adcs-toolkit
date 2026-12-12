"""msPKI-Enrollment-Servers decoding, ACE decoding and enum-ad assembly."""

from __future__ import annotations

from cesmap import ad
from cesmap.ad import MS_PKI_ENROLLMENT_SERVERS_GUID, decode_enrollment_servers, parse_aces, writers_for

from conftest import ALICE, BOB, build_sd, _basic_ace, _object_ace


def test_decode_five_field_value():
    values = [
        "1\n2\n0\nhttps://ca01.lab.local/LAB-CA01-CA_CES_Kerberos/service.svc/CES\n0",
        "2\n4\n0\nhttps://ca01.lab.local/LAB-CA01-CA_CES_UsernamePassword/service.svc/CES\n0",
    ]
    servers = decode_enrollment_servers(values)
    assert len(servers) == 2
    assert servers[0].priority == 1
    assert servers[0].auth_name == "Kerberos"
    assert servers[0].renewal_only is False
    assert servers[0].key_based_renewal is False
    assert servers[1].auth_name == "UsernamePassword"
    assert servers[1].uri.endswith("_CES_UsernamePassword/service.svc/CES")


def test_decode_crlf_and_four_fields():
    value = "10\r\n8\r\n1\r\nhttps://ces.lab.local/CA_CES_Certificate/service.svc/CES"
    servers = decode_enrollment_servers(value)
    assert len(servers) == 1
    assert servers[0].priority == 10
    assert servers[0].authentication == 8
    assert servers[0].renewal_only is True
    assert servers[0].key_based_renewal is None


def test_decode_orders_by_priority_and_skips_junk():
    servers = decode_enrollment_servers(
        [
            "9\n4\n0\nhttps://b/CA_CES_UsernamePassword/service.svc/CES\n0",
            "1\n2\n0\nhttps://a/CA_CES_Kerberos/service.svc/CES\n0",
            "not a server value",
            "",
        ]
    )
    assert [server.uri for server in servers] == [
        "https://a/CA_CES_Kerberos/service.svc/CES",
        "https://b/CA_CES_UsernamePassword/service.svc/CES",
    ]
    assert decode_enrollment_servers(None) == []
    assert decode_enrollment_servers([]) == []


def test_writers_for_attribute_guid(enrollment_service_sd):
    aces = parse_aces(enrollment_service_sd)
    assert len(aces) == 3
    writers = writers_for(aces)
    trustees = {trustee for trustee, _ in writers}
    assert ALICE in trustees
    assert BOB in trustees
    rights = {right for _, right in writers}
    assert "WriteProperty(msPKI-Enrollment-Servers)" in rights
    assert "WriteProperty(any)" in rights
    # 0x000F01FF is FULL_CONTROL, not the GENERIC_ALL bit; both are reported as
    # FullControl because either permits rewriting the attribute.
    assert "FullControl" in rights


def test_writers_ignore_deny_and_unrelated_guids():
    other = "11111111-2222-3333-4444-555555555555"
    sd = build_sd(
        [
            _object_ace(ALICE, 0x00000020, other),
            _basic_ace(BOB, 0x00000020, ace_type=0x01),
        ]
    )
    writers = writers_for(parse_aces(sd))
    assert writers == []
    assert MS_PKI_ENROLLMENT_SERVERS_GUID == "f22bd38f-a1d0-4832-8b28-0331438886a6"


class FakeConnection:
    def __init__(self, services, subtree, descriptors):
        self.services = services
        self.subtree = subtree
        self.descriptors = descriptors
        self.calls = []

    def search(self, base, ldap_filter, attributes, want_sd=False):
        self.calls.append((base, ldap_filter, tuple(attributes), want_sd))
        if "Enrollment Services" in base:
            result = []
            for index, attrs in enumerate(self.services):
                result.append(ad.Entry(dn="CN=CA%d,CN=Enrollment Services" % index, attributes=attrs, descriptor=self.descriptors[index]))
            return result
        return [ad.Entry(dn=dn, attributes=attrs) for dn, attrs in self.subtree]


def test_enum_ad_assembly(enrollment_service_sd):
    connection = FakeConnection(
        services=[
            {
                "name": ["LAB-CA01-CA"],
                "dNSHostName": ["ca01.lab.local"],
                "certificateTemplates": ["Machine", "User"],
                "msPKI-Enrollment-Servers": [
                    "1\n4\n0\nhttps://ca01.lab.local/LAB-CA01-CA_CES_UsernamePassword/service.svc/CES\n0"
                ],
            }
        ],
        subtree=[
            (
                "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local",
                {"msPKI-Enrollment-Servers": ["policy https://ca01.lab.local/ADPolicyProvider_CEP_Kerberos/service.svc/CEP"]},
            )
        ],
        descriptors=[enrollment_service_sd],
    )
    result = ad.enum_ad(connection, "CN=Configuration,DC=lab,DC=local")
    assert result.errors == []
    assert len(result.services) == 1
    service = result.services[0]
    assert service.name == "LAB-CA01-CA"
    assert service.dns_host_name == "ca01.lab.local"
    assert service.templates == ["Machine", "User"]
    assert service.servers[0].auth_name == "UsernamePassword"
    assert ALICE in {trustee for trustee, _ in service.writers}
    assert len(result.cep_urls) == 1
    assert result.cep_urls[0][1].endswith("/ADPolicyProvider_CEP_Kerberos/service.svc/CEP")
    assert connection.calls[0][3] is True
    assert "CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local" == connection.calls[0][0]


def test_enum_ad_survives_ldap_errors():
    class Broken:
        def search(self, *args, **kwargs):
            raise RuntimeError("ldap busy")

    result = ad.enum_ad(Broken(), "CN=Configuration,DC=lab,DC=local")
    assert result.services == []
    assert len(result.errors) == 2
    report = ad.format_report(result)
    assert "Enrollment services" in report
    assert "ERROR:" in report and "ldap busy" in report
