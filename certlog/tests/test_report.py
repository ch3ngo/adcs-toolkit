from __future__ import annotations

from certlog.report import analyse, render_text, requester_sam, san_identities

import helpers

EXPECTED_CODES = [
    "SAN_DIFFERS_FROM_REQUESTER",
    "CA_TRUE_FROM_NON_SUBCA_TEMPLATE",
    "NO_SID_EXTENSION",
    "SUSPICIOUS_REQUEST_ATTRIBUTES",
]


def test_vulnerable_report_is_exactly_four_findings(vulnerable_records) -> None:
    findings = analyse(vulnerable_records)
    assert len(findings) == 4
    assert [finding.code for finding in findings] == EXPECTED_CODES
    assert [finding.request_id for finding in findings] == [1, 4, 2, 3]


def test_finding_details(vulnerable_records) -> None:
    findings = {finding.code: finding for finding in analyse(vulnerable_records)}

    san = findings["SAN_DIFFERS_FROM_REQUESTER"]
    assert "administrator" in san.detail
    assert san.template == "User"
    assert san.severity == "HIGH"

    no_sid = findings["NO_SID_EXTENSION"]
    assert no_sid.request_id == 2
    assert no_sid.serial == "2B3C4D5E6F708192A3B4C5D6E7F802"

    certfile = findings["SUSPICIOUS_REQUEST_ATTRIBUTES"]
    assert certfile.request_id == 3
    assert "certfile" in certfile.evidence["attributes"]

    ca_true = findings["CA_TRUE_FROM_NON_SUBCA_TEMPLATE"]
    assert ca_true.request_id == 4
    assert ca_true.template == "User"


def test_clean_report_is_empty(clean_records) -> None:
    assert analyse(clean_records) == []


def test_render_text(vulnerable_records, clean_records) -> None:
    vulnerable = render_text("vulnerable", vulnerable_records, analyse(vulnerable_records))
    assert "4 findings" in vulnerable
    assert "NO_SID_EXTENSION" in vulnerable
    clean = render_text("clean", clean_records, analyse(clean_records))
    assert "0 findings" in clean


def test_requester_reduction() -> None:
    assert requester_sam("LAB\\alice") == "alice"
    assert requester_sam("alice@lab.local") == "alice"
    assert requester_sam("") == ""


def test_san_identities_ignores_sid_urls(vulnerable_records) -> None:
    identities = san_identities(vulnerable_records[0])
    assert identities == {"administrator", "dc01"}
