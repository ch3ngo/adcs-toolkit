"""Contract tests for the AD CS detection pack.

Checks, without needing Windows or the lab:
  - every Sigma rule parses as YAML and has the required metadata
  - ids are unique uuid4 values
  - every rule has a matching KQL file
  - every rule has a positive and a negative fixture, marked synthetic, and
    the fixture EventID is one the rule declares

Run with: /path/to/venv/bin/pytest -q tests/
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SIGMA = ROOT / "sigma"
KQL = ROOT / "kql"
FIXTURES = ROOT / "tests" / "fixtures"

RULES = sorted(SIGMA.glob("*.yml"))
RULE_IDS = [path.stem for path in RULES]


def load_rule(path: Path) -> dict:
    with path.open(encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    assert isinstance(data, dict), f"{path.name}: rule is not a mapping"
    return data


def collect_event_ids(node) -> set[int]:
    """Collect every EventID value declared anywhere under detection."""
    found: set[int] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "EventID":
                if isinstance(value, list):
                    found.update(int(item) for item in value)
                else:
                    found.add(int(value))
            else:
                found.update(collect_event_ids(value))
    elif isinstance(node, list):
        for item in node:
            found.update(collect_event_ids(item))
    return found


def test_rules_exist():
    assert RULES, "no Sigma rules found"


@pytest.mark.parametrize("path", RULES, ids=RULE_IDS)
def test_rule_metadata(path: Path):
    rule = load_rule(path)
    for key in ("title", "id", "status", "logsource", "detection", "falsepositives", "references"):
        assert rule.get(key), f"{path.name}: missing {key}"

    parsed = uuid.UUID(str(rule["id"]))
    assert parsed.version == 4, f"{path.name}: id is not uuid4"
    assert isinstance(rule["falsepositives"], list) and rule["falsepositives"], (
        f"{path.name}: falsepositives must be a non-empty list"
    )
    assert rule["detection"].get("condition"), f"{path.name}: detection has no condition"
    assert collect_event_ids(rule["detection"]), f"{path.name}: no EventID in detection"


@pytest.mark.parametrize("path", RULES, ids=RULE_IDS)
def test_rule_kql_exists(path: Path):
    target = KQL / f"{path.stem}.kql"
    assert target.exists(), f"{path.name}: missing kql/{path.stem}.kql"
    assert target.read_text(encoding="utf-8").strip(), f"{target.name}: empty"


@pytest.mark.parametrize("path", RULES, ids=RULE_IDS)
def test_rule_fixtures(path: Path):
    rule = load_rule(path)
    declared = collect_event_ids(rule["detection"])
    directory = FIXTURES / path.stem

    for kind in ("positive", "negative"):
        fixture_path = directory / f"{kind}.json"
        assert fixture_path.exists(), f"{path.name}: missing {fixture_path}"
        document = json.loads(fixture_path.read_text(encoding="utf-8"))
        # synthetic=true marks a constructed fixture; synthetic=false marks a
        # real capture from the lab (see the ESC1/ESC2/ESC3 wave, 02/12/2026).
        # A real capture must carry the time it was taken.
        synthetic = document.get("synthetic")
        assert isinstance(synthetic, bool), f"{fixture_path}: synthetic must be a bool"
        if synthetic is False:
            assert document.get("captured"), f"{fixture_path}: real capture without 'captured'"
        assert document.get("rule") == path.stem, f"{fixture_path}: wrong rule field"
        event = document.get("event")
        assert isinstance(event, dict), f"{fixture_path}: missing event object"
        for field in ("EventID", "Channel", "Computer", "Provider"):
            assert event.get(field), f"{fixture_path}: missing {field}"

        # The positive must be the event type the rule declares. A negative is
        # allowed to be a different (normal) event, for example a 4887 where
        # the rule is a 4900 signature with no benign instance.
        if kind == "positive":
            assert event.get("EventID") in declared, (
                f"{fixture_path}: EventID {event.get('EventID')} not declared in the rule "
                f"({sorted(declared)})"
            )


def test_certighost_fixture_retains_only_legacy_attribute_markers():
    rule_name = "adcs_request_legacy_attributes"
    fixture_path = FIXTURES / rule_name / "positive_certighost.json"
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    assert fixture["rule"] == rule_name
    assert fixture["kind"] == "positive"
    assert fixture["synthetic"] is False
    assert fixture["captured"]
    event = fixture["event"]
    assert event["EventID"] == 4886
    assert event["Channel"] == "Security"
    assert event["Provider"] == "Microsoft-Windows-Security-Auditing"
    assert "cdc:" in event["Attributes"]
    assert "rmd:" in event["Attributes"]

    detection = load_rule(SIGMA / f"{rule_name}.yml")["detection"]
    assert event["EventID"] in detection["selection"]["EventID"]
    markers = detection["legacy_attribute"]["Attributes|contains"]
    assert {"cdc:", "rmd:"}.issubset(markers)


def test_h1_keyusage_fixture_covers_sigma_selection():
    rule_name = "adcs_template_flags_is_ca"
    fixture_path = FIXTURES / rule_name / "positive_keyusage.json"
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    assert fixture["rule"] == rule_name
    assert fixture["kind"] == "positive"
    assert fixture["synthetic"] is False
    assert fixture["captured"] == "11/12/2026"
    event = fixture["event"]
    detection = load_rule(SIGMA / f"{rule_name}.yml")["detection"]
    selection = detection["selection_keyusage"]
    assert selection.items() <= event.items()
    assert "selection_keyusage" in detection["condition"]


def test_rule_ids_unique():
    ids = [str(load_rule(path)["id"]) for path in RULES]
    duplicates = {item for item in ids if ids.count(item) > 1}
    assert not duplicates, f"duplicate rule ids: {duplicates}"


def test_fixture_folders_match_rules():
    folders = {path.name for path in FIXTURES.iterdir() if path.is_dir()}
    assert folders == set(RULE_IDS), (
        f"fixture folders without a rule: {sorted(folders - set(RULE_IDS))}; "
        f"rules without a folder: {sorted(set(RULE_IDS) - folders)}"
    )
