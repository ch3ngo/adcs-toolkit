"""CLI wiring: analyze, table, fail-on and diff exit codes."""

import json
import os

from escaudit.cli import main

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def test_analyze_writes_the_report(tmp_path):
    out = tmp_path / "report.json"
    code = main(["analyze", os.path.join(FIXTURES, "dirty_ca.json"), "--json", str(out)])
    assert code == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["summary"]["total"] == 7
    assert report["source"]["file"].endswith("dirty_ca.json")


def test_analyze_table_mode_prints_the_summary(capsys):
    code = main(["analyze", os.path.join(FIXTURES, "clean_ca.json"), "--table"])
    captured = capsys.readouterr().out
    assert code == 0
    assert "escaudit: 0 finding(s)" in captured
    assert "No findings." in captured


def test_fail_on_threshold(tmp_path):
    dirty = os.path.join(FIXTURES, "dirty_ca.json")
    clean = os.path.join(FIXTURES, "clean_ca.json")
    assert main(["analyze", dirty, "--json", str(tmp_path / "d.json"), "--fail-on", "CRITICAL"]) == 2
    assert main(["analyze", clean, "--json", str(tmp_path / "c.json"), "--fail-on", "CRITICAL"]) == 0


def test_diff_exit_code(tmp_path, capsys):
    dirty = os.path.join(FIXTURES, "dirty_ca.json")
    clean = os.path.join(FIXTURES, "clean_ca.json")
    baseline = tmp_path / "baseline.json"
    current = tmp_path / "current.json"
    main(["analyze", clean, "--json", str(baseline)])
    main(["analyze", dirty, "--json", str(current)])
    code = main(["diff", str(baseline), str(current), "--table"])
    out = capsys.readouterr().out
    assert code == 1
    assert "7 added" in out
