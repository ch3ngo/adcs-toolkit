from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from certlog.model import load_requests
from certlog.sources import open_source


@pytest.fixture(scope="module")
def vulnerable_document(fixtures_dir: Path) -> dict:
    return json.loads((fixtures_dir / "vulnerable.json").read_text(encoding="utf-8"))


def test_records_are_sorted_and_complete(vulnerable_records) -> None:
    assert [record.request_id for record in vulnerable_records] == [1, 2, 3, 4, 5]


def test_request_fields(vulnerable_records) -> None:
    record = vulnerable_records[0]
    assert record.requester == "LAB\\alice"
    assert record.disposition == 3
    assert record.disposition_name == "ISSUED"
    assert record.template == "User"
    assert record.serial == "1A2B3C4D5E6F708192A3B4C5D6E7F801"
    assert record.not_before.isoformat() == "2026-11-01T00:00:00+00:00"
    assert record.cert is not None
    assert record.cert_error is None
    assert record.archived_key is False


def test_template_from_attribute_table(vulnerable_records) -> None:
    # Request 2 has no CertificateTemplate in its raw attribute string; the
    # template comes from the RequestAttribute table.
    record = vulnerable_records[1]
    assert "CertificateTemplate" not in record.raw["RequestAttributes"]
    assert record.template == "User"


def test_certfile_attribute(vulnerable_records) -> None:
    record = vulnerable_records[2]
    assert record.attributes.get("certfile") == "\\\\10.0.0.99\\share\\x.cer"
    assert record.attributes.suspicious == ["certfile"]


def test_partition_and_archived_key(vulnerable_records) -> None:
    record = vulnerable_records[4]
    assert record.crl_partition_index == 1
    assert record.archived_key is True


def test_serial_keys_match_certificate(vulnerable_records) -> None:
    record = vulnerable_records[0]
    assert "1A2B3C4D5E6F708192A3B4C5D6E7F801" in record.serial_keys


def test_to_dict_is_json_safe(vulnerable_records) -> None:
    payload = vulnerable_records[0].to_dict()
    text = json.dumps(payload)
    assert payload["request_id"] == 1
    assert payload["certificate"]["sid"].startswith("S-1-5-21-")
    assert "der_base64" not in payload["certificate"]
    with_der = vulnerable_records[0].to_dict(include_der=True)
    assert base64.b64decode(with_der["certificate"]["der_base64"]).startswith(b"\x30")


def test_jsonl_dump_has_one_line_per_request(vulnerable_path: Path, tmp_path: Path) -> None:
    output = tmp_path / "out.jsonl"
    with open_source(vulnerable_path) as source:
        records, _ = load_requests(source)
    lines = [json.dumps(record.to_dict()) for record in records]
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    rows = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 5
    assert rows[1]["certificate"]["sid_present"] is False


def test_clean_fixture_parses(clean_records) -> None:
    assert len(clean_records) == 2
    assert all(record.cert is not None for record in clean_records)
    assert all(record.cert.sid_present for record in clean_records)
