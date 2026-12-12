"""CLI: offline JSON, certlog, table, JSON and fail-on."""

import json
import os

import pytest

from oidlink.cli import main

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def _fixture(name):
    return os.path.join(FIXTURES, name)


def test_offline_json_reports_six_findings(capsys):
    assert main(["--ldap-json", _fixture("vulnerable.json"), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["total"] == 6
    assert report["summary"]["by_kind"]["esc13_link"] == 3


def test_clean_fixture_is_clean(capsys):
    assert main(["--ldap-json", _fixture("clean.json"), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["findings"] == []


def test_fail_on_high_exits_two(capsys):
    assert main(["--ldap-json", _fixture("vulnerable.json"), "--fail-on", "high"]) == 2


def test_fail_on_high_is_zero_when_clean(capsys):
    assert main(["--ldap-json", _fixture("clean.json"), "--fail-on", "high"]) == 0


def test_table_contains_findings_and_inventory(capsys):
    assert main(["--ldap-json", _fixture("vulnerable.json")]) == 0
    out = capsys.readouterr().out
    assert "FINDINGS" in out
    assert "TEMPLATES" in out
    assert "OID OBJECTS" in out
    assert "esc13_link" in out
    assert "ESC13-Admins" in out


def test_certlog_option_is_used(capsys):
    assert main(
        [
            "--ldap-json",
            _fixture("vulnerable.json"),
            "--certlog",
            _fixture("certlog.jsonl"),
            "--json",
        ]
    ) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["certlog"]["records"] == 3
    assert report["certlog"]["policy_counts"]["1.3.6.1.4.1.311.21.1"] == 1


def test_json_out_writes_the_report(tmp_path, capsys):
    out = tmp_path / "report.json"
    assert main(["--ldap-json", _fixture("vulnerable.json"), "--json-out", str(out)]) == 0
    assert "FINDINGS" in capsys.readouterr().out
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["summary"]["total"] == 6


def test_missing_credentials_is_a_usage_error():
    with pytest.raises(SystemExit) as excinfo:
        main([])
    assert excinfo.value.code == 2


def test_missing_file_returns_two(capsys):
    assert main(["--ldap-json", "/nonexistent/ldap.json", "--json"]) == 2
    assert "oidlink:" in capsys.readouterr().err
