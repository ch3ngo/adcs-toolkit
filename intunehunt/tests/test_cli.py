"""CLI tests: JSON output, table filtering, exit codes, probe subcommand."""

from __future__ import annotations

import json

from intunehunt.cli import main

DOMAIN = "corp.local"
CONNECTOR = "CORP\\svc-ndes$"


def _scan_args(certipy_fixture, intune_fixture, *extra):
    return [
        "scan",
        "--certipy",
        str(certipy_fixture),
        "--intune",
        str(intune_fixture),
        "--domain",
        DOMAIN,
        "--connector-account",
        CONNECTOR,
        *extra,
    ]


def test_scan_json_reports_one_finding(capsys, certipy_fixture, intune_fixture):
    code = main(_scan_args(certipy_fixture, intune_fixture, "--json"))
    assert code == 0

    result = json.loads(capsys.readouterr().out)
    assert result["tool"] == "intunehunt"
    assert result["domain"] == DOMAIN
    assert result["summary"]["profiles_evaluated"] == 3
    assert result["summary"]["findings"] == 1
    assert result["summary"]["max_severity"] == "HIGH"

    finding = result["findings"][0]
    assert finding["profile"] == "Corp Wi-Fi (PKCS)"
    assert finding["spoofable_token"] == "{{DeviceName}}"
    assert finding["spoofable_field"] == "subjectAlternativeNameFormatString"
    assert finding["connector_enroll"] is True
    assert finding["template_esc1"] is True


def test_scan_json_lists_unevaluated_profiles(capsys, certipy_fixture, intune_fixture):
    main(_scan_args(certipy_fixture, intune_fixture, "--json"))
    result = json.loads(capsys.readouterr().out)
    evaluated = {e["profile"]: e for e in result["evaluations"]}
    assert evaluated["AAD device ID"]["exploitable"] is False
    assert evaluated["Cloud SAN"]["domain_match"] is False


def test_scan_table_hides_non_exploitable_profiles(capsys, certipy_fixture, intune_fixture):
    main(_scan_args(certipy_fixture, intune_fixture))
    out = capsys.readouterr().out
    assert "Corp Wi-Fi (PKCS)" in out
    assert "AAD device ID" not in out
    assert "Cloud SAN" not in out
    assert "profiles evaluated: 3, findings: 1, max severity: HIGH" in out


def test_fail_on_high_returns_two(certipy_fixture, intune_fixture):
    assert main(_scan_args(certipy_fixture, intune_fixture, "--fail-on", "high")) == 2
    assert main(_scan_args(certipy_fixture, intune_fixture, "--fail-on", "critical")) == 0


def test_template_only_scan_without_intune(capsys, certipy_fixture):
    code = main(["scan", "--certipy", str(certipy_fixture), "--domain", DOMAIN, "--json"])
    assert code == 0
    result = json.loads(capsys.readouterr().out)
    assert result["summary"]["profiles_evaluated"] == 0
    names = [f["template"] for f in result["findings"]]
    assert names == ["IntuneConnector"]
    assert result["findings"][0]["source"] == "certipy"


def test_domain_defaults_to_the_ca_dns_suffix(capsys, certipy_fixture, intune_fixture):
    args = ["scan", "--certipy", str(certipy_fixture), "--intune", str(intune_fixture), "--json"]
    main(args)
    result = json.loads(capsys.readouterr().out)
    assert result["domain"] == "corp.local"


def test_probe_subcommand_json(capsys, stub_server):
    assert main(["probe", stub_server, "--json", "--timeout", "5"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["admin_anonymous"] is False
    assert result["ntlm_negotiated"] is True


def test_scan_with_probe(capsys, certipy_fixture, intune_fixture, stub_server):
    code = main(_scan_args(certipy_fixture, intune_fixture, "--probe", stub_server, "--json"))
    assert code == 0
    result = json.loads(capsys.readouterr().out)
    assert result["probe"]["ntlm_negotiated"] is True
    assert result["probe"]["checks"][0]["status"] == 401


def test_missing_fixture_returns_one(capsys):
    assert main(["scan", "--certipy", "/nonexistent/find.json"]) == 1
    assert "intunehunt:" in capsys.readouterr().err
