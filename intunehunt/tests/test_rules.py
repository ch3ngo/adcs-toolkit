"""Rule evaluation tests, including the T10 acceptance fixture."""

from __future__ import annotations

import pytest

from intunehunt.certipy import Template, load_certipy
from intunehunt.profiles import load_profiles
from intunehunt.rules import (
    bare_account,
    domain_matches,
    evaluate_profile,
    evaluate_template_only,
    san_domain,
    spoofable_tokens,
)

DOMAIN = "corp.local"
CONNECTOR = "CORP\\svc-ndes$"


@pytest.fixture(scope="module")
def data(certipy_fixture, intune_fixture):
    return load_certipy(str(certipy_fixture)), load_profiles(str(intune_fixture))


def _evaluate(data, domain=DOMAIN, connector=CONNECTOR):
    certipy, profiles = data
    return [
        evaluate_profile(p, certipy.templates, domain, connector_account=connector)
        for p in profiles
    ]


def test_three_profiles_are_loaded(data):
    _certipy, profiles = data
    assert len(profiles) == 3
    assert {p.name for p in profiles} == {"Corp Wi-Fi (PKCS)", "AAD device ID", "Cloud SAN"}


def test_only_the_ad_domain_san_is_flagged(data):
    evaluations = _evaluate(data)
    flagged = [e for e in evaluations if e.exploitable]
    assert len(flagged) == 1

    finding = flagged[0]
    assert finding.profile == "Corp Wi-Fi (PKCS)"
    assert finding.template == "IntuneConnector"
    assert finding.spoofable_token == "{{DeviceName}}"
    assert finding.spoofable_field == "subjectAlternativeNameFormatString"
    assert finding.san_domain == "corp.local"
    assert finding.domain_match is True
    assert finding.template_esc1 is True
    assert finding.connector_enroll is True
    assert finding.severity == "HIGH"


def test_aad_device_id_is_not_flagged(data):
    evaluations = _evaluate(data)
    aad = next(e for e in evaluations if e.profile == "AAD device ID")
    assert aad.exploitable is False
    assert aad.spoofable_token is None
    assert aad.spoofable_field is None
    assert any("no spoofable SAN variable" in reason for reason in aad.reasons)


def test_cloud_domain_is_not_flagged_for_domain_mismatch(data):
    evaluations = _evaluate(data)
    cloud = next(e for e in evaluations if e.profile == "Cloud SAN")
    assert cloud.exploitable is False
    assert cloud.spoofable_token == "{{DeviceName}}"
    assert cloud.san_domain == "cloud.example"
    assert cloud.domain_match is False
    assert any("does not match" in reason for reason in cloud.reasons)


def test_missing_connector_account_lowers_severity_but_still_flags(data):
    evaluations = _evaluate(data, connector=None)
    finding = next(e for e in evaluations if e.profile == "Corp Wi-Fi (PKCS)")
    assert finding.exploitable is True
    assert finding.severity == "MEDIUM"
    assert finding.connector_enroll is None


def test_connector_without_enroll_right_is_not_exploitable(data):
    _certipy, profiles = data
    profile = next(p for p in profiles if p.name == "Corp Wi-Fi (PKCS)")
    templates = {
        "intuneconnector": Template(
            name="IntuneConnector",
            enrollee_supplies_subject=True,
            client_auth=True,
            enroll_principals=["CORP\\svc-ndes$"],
        )
    }
    finding = evaluate_profile(
        profile, templates, DOMAIN, connector_account="CORP\\svc-other$"
    )
    assert finding.exploitable is False
    assert finding.connector_enroll is False
    assert finding.severity == "LOW"


def test_broad_group_enroll_counts_as_connector_enroll(data):
    _certipy, profiles = data
    profile = next(p for p in profiles if p.name == "Corp Wi-Fi (PKCS)")
    templates = {
        "intuneconnector": Template(
            name="IntuneConnector",
            enrollee_supplies_subject=True,
            client_auth=True,
            enroll_principals=["CORP\\Domain Computers"],
        )
    }
    finding = evaluate_profile(profile, templates, DOMAIN, connector_account="CORP\\svc-other$")
    assert finding.connector_enroll is True
    assert any("Domain Computers".lower() in reason.lower() for reason in finding.reasons)


def test_gmsa_flag_is_carried_through(data):
    certipy, profiles = data
    profile = next(p for p in profiles if p.name == "Corp Wi-Fi (PKCS)")
    finding = evaluate_profile(
        profile, certipy.templates, DOMAIN, connector_account=CONNECTOR, connector_is_gmsa=True
    )
    assert finding.gmsa is True


@pytest.mark.parametrize(
    "fmt,expected",
    [
        ("{{DeviceName}}.corp.local", "corp.local"),
        ("{{DeviceName}}.CORP.LOCAL", "corp.local"),
        ("AAD_Device_ID", None),
        ("CN={{DeviceName}},DC=corp,DC=local", "corp.local"),
        ("{{FullyQualifiedDomainName}}", None),
        ("", None),
        (None, None),
    ],
)
def test_san_domain_extraction(fmt, expected):
    assert san_domain(fmt) == expected


def test_domain_matches_allows_subdomains():
    assert domain_matches("dev.corp.local", "corp.local") is True
    assert domain_matches("corp.local", "corp.local") is True
    assert domain_matches("cloud.example", "corp.local") is False
    assert domain_matches(None, "corp.local") is None


def test_spoofable_tokens_only_counts_known_variables():
    assert spoofable_tokens("{{DeviceName}}.corp.local") == ["DeviceName"]
    assert spoofable_tokens("{{IMEI}}.{{SerialNumber}}") == ["IMEI", "SerialNumber"]
    assert spoofable_tokens("{{AAD_Device_ID}}") == []
    assert spoofable_tokens("AAD_Device_ID") == []


def test_bare_account_normalisation():
    assert bare_account("CORP\\svc-ndes$") == "svc-ndes$"
    assert bare_account("svc-ndes$@corp.local") == "svc-ndes$"
    assert bare_account("CORP\\SVC-NDES$") == "svc-ndes$"


def test_fqdn_san_is_flagged_medium():
    template = Template(name="IntuneConnector", enrollee_supplies_subject=True, client_auth=True)
    from intunehunt.profiles import Profile

    profile = Profile(
        id="p",
        name="FQDN profile",
        kind="pkcs",
        template="IntuneConnector",
        san_format="{{FullyQualifiedDomainName}}",
    )
    finding = evaluate_profile(
        profile, {"intuneconnector": template}, DOMAIN, connector_account=CONNECTOR
    )
    assert finding.exploitable is True
    assert finding.severity == "MEDIUM"
    assert any("full FQDN" in reason for reason in finding.reasons)


def test_template_only_finding_for_connector_looking_esc1():
    templates = {
        "ndes-scep": Template(name="NDES-SCEP", enrollee_supplies_subject=True, client_auth=True),
        "user": Template(name="User", enrollee_supplies_subject=False, client_auth=True),
        "plain": Template(name="Plain", enrollee_supplies_subject=True, client_auth=True),
    }
    findings = evaluate_template_only(templates, referenced=[])
    names = [f.template for f in findings]
    assert names == ["NDES-SCEP"]
    assert findings[0].source == "certipy"
    assert findings[0].severity == "MEDIUM"


def test_template_only_skips_referenced_templates():
    templates = {"ndes-scep": Template(name="NDES-SCEP", enrollee_supplies_subject=True, client_auth=True)}
    assert evaluate_template_only(templates, referenced=["NDES-SCEP"]) == []
