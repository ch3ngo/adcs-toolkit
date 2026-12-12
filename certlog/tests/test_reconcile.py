from __future__ import annotations

import csv
from pathlib import Path

from certlog.events import load_template_flags, read_auth_events, read_ca_events
from certlog.reconcile import reconcile, render_text

GOLDEN_SERIAL = "5F5F5F5F5F5F5F5F5F5F5F5F5F5F5F5F"


def test_vulnerable_reconcile_flags_golden_and_unpersisted(fixtures_dir: Path, vulnerable_records) -> None:
    ca = read_ca_events(fixtures_dir / "vulnerable-ca-events.csv")
    auth = read_auth_events(fixtures_dir / "vulnerable-4768.csv")
    findings, stats = reconcile(vulnerable_records, ca, auth)

    assert len(ca) == 2
    assert len(auth) == 2
    assert [finding.code for finding in findings] == [
        "AUTH_CERT_NEVER_ISSUED",
        "ISSUED_NOT_IN_DATABASE",
    ]

    golden, missing = findings
    assert golden.serial == GOLDEN_SERIAL
    assert golden.severity == "CRITICAL"
    assert "never issued by this CA" in golden.detail

    assert missing.request_id == 9002
    assert missing.serial == "7A7A7A7A7A7A7A7A7A7A7A7A7A7A7A7A"
    assert missing.donotpersist is False

    assert stats.ca_events_matched == 1
    assert stats.auth_events_matched == 1


def test_donotpersist_flag_from_template_flags(fixtures_dir: Path, vulnerable_records) -> None:
    ca = read_ca_events(fixtures_dir / "vulnerable-ca-events.csv")
    auth = read_auth_events(fixtures_dir / "vulnerable-4768.csv")
    flags = load_template_flags(fixtures_dir / "vulnerable-template-flags.json")
    assert flags["nopersist"] == 0x1000

    findings, _ = reconcile(vulnerable_records, ca, auth, template_flags=flags)
    missing = findings[1]
    assert missing.donotpersist is True
    assert "DONOTPERSISTINDB" in missing.detail
    assert missing.evidence["template_flags"] == "0x1000"


def test_clean_reconcile_is_empty(fixtures_dir: Path, clean_records) -> None:
    ca = read_ca_events(fixtures_dir / "clean-ca-events.csv")
    auth = read_auth_events(fixtures_dir / "clean-4768.csv")
    findings, stats = reconcile(clean_records, ca, auth)
    assert findings == []
    assert stats.ca_events_matched == 2
    assert stats.auth_events_matched == 2


def test_thumbprint_only_match(fixtures_dir: Path, clean_records) -> None:
    """A 4768 without a serial still matches on the certificate thumbprint."""
    ca: list = []
    auth = read_auth_events(fixtures_dir / "clean-4768.csv")
    auth[0].serial_raw = None
    findings, stats = reconcile(clean_records, ca, auth)
    assert findings == []
    assert stats.auth_events_matched == 2


def test_text_rendering(fixtures_dir: Path, vulnerable_records) -> None:
    ca = read_ca_events(fixtures_dir / "vulnerable-ca-events.csv")
    auth = read_auth_events(fixtures_dir / "vulnerable-4768.csv")
    findings, stats = reconcile(vulnerable_records, ca, auth)
    text = render_text(findings, stats)
    assert "2 findings" in text
    assert "AUTH_CERT_NEVER_ISSUED" in text


def test_header_flexibility(tmp_path: Path) -> None:
    path = tmp_path / "flexible.csv"
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["Event ID", "Time Created", "Request Id", "Requester", "Attributes", "Serial Number"])
        writer.writerow([4886, "2026-11-20 09:00:00", "7", "LAB\\alice", "CertificateTemplate:User", "0x1234"])
    events = read_ca_events(path)
    assert len(events) == 1
    assert events[0].event_id == 4886
    assert events[0].request_id == 7
    assert events[0].serial_raw == "0x1234"
    assert events[0].time is not None
