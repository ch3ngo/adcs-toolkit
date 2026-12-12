"""Diff behaviour between a clean and a vulnerable analysis."""

import copy

from escaudit.diff import diff_reports


def test_diff_reports_every_new_finding(clean_report, dirty_report):
    result = diff_reports(clean_report, dirty_report)
    assert result["summary"]["added"] == 7
    assert result["summary"]["removed"] == 0
    assert result["summary"]["changed"] == 0
    assert {item["id"] for item in result["added"]} == {"ESC1", "ESC4", "ESC6", "H1", "H2", "H3", "H10"}


def test_diff_is_directional(clean_report, dirty_report):
    result = diff_reports(dirty_report, clean_report)
    assert result["summary"]["removed"] == 7
    assert result["summary"]["added"] == 0


def test_diff_detects_a_severity_change(dirty_report):
    baseline = copy.deepcopy(dirty_report)
    current = copy.deepcopy(dirty_report)
    for finding in baseline["findings"]:
        if finding["id"] == "H3":
            finding["severity"] = "MEDIUM"
    result = diff_reports(baseline, current)
    assert result["summary"]["changed"] == 1
    changed = result["changed"][0]
    assert changed["id"] == "H3"
    assert changed["from_severity"] == "MEDIUM"
    assert changed["to_severity"] == "HIGH"


def test_diff_of_identical_reports_is_empty(dirty_report):
    result = diff_reports(dirty_report, dirty_report)
    assert result["summary"] == {
        "added": 0,
        "removed": 0,
        "changed": 0,
        "baseline_total": len(dirty_report["findings"]),
        "current_total": len(dirty_report["findings"]),
    }
