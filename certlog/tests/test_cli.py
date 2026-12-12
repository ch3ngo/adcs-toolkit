from __future__ import annotations

import json
from pathlib import Path

from certlog.cli import main


def test_dump_writes_jsonl(vulnerable_path: Path, tmp_path: Path, capsys) -> None:
    output = tmp_path / "out.jsonl"
    assert main(["dump", "--edb", str(vulnerable_path), "--jsonl", str(output)]) == 0
    lines = output.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 5
    first = json.loads(lines[0])
    assert first["request_id"] == 1
    assert first["certificate"]["sid_present"] is True


def test_dump_stdout_and_limit(vulnerable_path: Path, capsys) -> None:
    assert main(["dump", "--edb", str(vulnerable_path), "--limit", "2"]) == 0
    captured = capsys.readouterr()
    assert len(captured.out.splitlines()) == 2


def test_dump_include_der(vulnerable_path: Path, capsys) -> None:
    assert main(["dump", "--edb", str(vulnerable_path), "--limit", "1", "--include-der"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert "der_base64" in payload["certificate"]


def test_report_text_and_exit_codes(clean_path: Path, vulnerable_path: Path, capsys) -> None:
    assert main(["report", "--edb", str(clean_path)]) == 0
    assert "0 findings" in capsys.readouterr().out

    assert main(["report", "--edb", str(vulnerable_path), "--fail-on-findings"]) == 1
    captured = capsys.readouterr()
    assert "4 findings" in captured.out


def test_report_json(vulnerable_path: Path, capsys) -> None:
    assert main(["report", "--edb", str(vulnerable_path), "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["requests"] == 5
    assert len(document["findings"]) == 4
    assert {item["code"] for item in document["findings"]} == {
        "SAN_DIFFERS_FROM_REQUESTER",
        "CA_TRUE_FROM_NON_SUBCA_TEMPLATE",
        "NO_SID_EXTENSION",
        "SUSPICIOUS_REQUEST_ATTRIBUTES",
    }


def test_reconcile_cli(vulnerable_path: Path, fixtures_dir: Path, capsys) -> None:
    argv = [
        "reconcile",
        "--edb",
        str(vulnerable_path),
        "--events",
        str(fixtures_dir / "vulnerable-ca-events.csv"),
        "--auth",
        str(fixtures_dir / "vulnerable-4768.csv"),
        "--template-flags",
        str(fixtures_dir / "vulnerable-template-flags.json"),
        "--json",
        "--fail-on-findings",
    ]
    assert main(argv) == 1
    document = json.loads(capsys.readouterr().out)
    assert document["stats"]["ca_events"] == 2
    assert [item["code"] for item in document["findings"]] == [
        "AUTH_CERT_NEVER_ISSUED",
        "ISSUED_NOT_IN_DATABASE",
    ]
    assert document["findings"][1]["donotpersist"] is True


def test_schema_command(vulnerable_path: Path, capsys) -> None:
    assert main(["schema", "--edb", str(vulnerable_path), "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["kind"] == "fixture"
    names = {table["name"] for table in document["tables"]}
    assert "Request" in names and "Certificate" in names

    assert main(["schema", "--edb", str(vulnerable_path), "--count"]) == 0
    assert "rows=5" in capsys.readouterr().out


def test_missing_database_is_a_clean_error(tmp_path: Path, capsys) -> None:
    assert main(["report", "--edb", str(tmp_path / "absent.edb")]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "cannot read" in captured.err
