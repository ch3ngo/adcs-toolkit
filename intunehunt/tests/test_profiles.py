"""Profile reader tests: Graph deviceConfigurations and settings catalog."""

from __future__ import annotations

from pathlib import Path

from intunehunt.certipy import load_certipy
from intunehunt.profiles import load_profiles
from intunehunt.rules import evaluate_profile

FIXTURES = Path(__file__).parent / "fixtures"


def test_settings_catalog_profile_is_extracted():
    profiles = load_profiles(str(FIXTURES / "intune_settings_catalog.json"))
    assert len(profiles) == 1
    profile = profiles[0]
    assert profile.name == "SCEP via settings catalog"
    assert profile.template == "IntuneConnector"
    assert profile.san_format == "{{DeviceName}}.corp.local"
    assert profile.kind.startswith("settings-catalog")


def test_settings_catalog_profile_is_flagged(certipy_fixture):
    certipy = load_certipy(str(certipy_fixture))
    profile = load_profiles(str(FIXTURES / "intune_settings_catalog.json"))[0]
    finding = evaluate_profile(
        profile,
        certipy.templates,
        "corp.local",
        connector_account="CORP\\svc-ndes$",
    )
    assert finding.exploitable is True
    assert finding.spoofable_token == "{{DeviceName}}"
    assert finding.severity == "HIGH"


def test_graph_profiles_carry_eku_and_ca(intune_fixture):
    profiles = load_profiles(str(intune_fixture))
    wifi = next(p for p in profiles if p.name == "Corp Wi-Fi (PKCS)")
    assert wifi.kind == "pkcs"
    assert wifi.ca == "LAB-CA01-CA"
    assert "1.3.6.1.5.5.7.3.2" in wifi.eku_oids
    scep = next(p for p in profiles if p.name == "Cloud SAN")
    assert scep.kind == "scep"
