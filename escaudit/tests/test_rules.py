"""Rule engine against the synthetic fixtures."""

from escaudit.rules import RULE_IDS

EXPECTED_DIRTY = ["ESC1", "ESC4", "ESC6", "H1", "H10", "H2", "H3"]


def test_clean_ca_produces_zero_findings(clean_report):
    assert clean_report["findings"] == []
    assert clean_report["summary"]["total"] == 0
    assert clean_report["summary"]["by_severity"]["CRITICAL"] == 0


def test_clean_ca_states_what_it_could_not_assess(clean_report):
    ids = {item["id"] for item in clean_report["unassessable"]}
    assert {"ESC8", "ESC10", "ESC12", "ESC14"} <= ids


def test_dirty_ca_findings_are_exactly_the_expected_set(dirty_report):
    ids = sorted(finding["id"] for finding in dirty_report["findings"])
    assert ids == EXPECTED_DIRTY


def test_every_finding_has_the_contract_fields(dirty_report):
    for finding in dirty_report["findings"]:
        for key in (
            "id",
            "title",
            "severity",
            "confidence",
            "asset_type",
            "asset",
            "principal",
            "evidence",
            "preconditions_unmet",
        ):
            assert key in finding, (finding.get("id"), key)
        assert finding["severity"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        assert finding["confidence"] in ("confirmed", "latent")
        assert isinstance(finding["evidence"], list) and finding["evidence"]
        for item in finding["evidence"]:
            assert "attribute" in item and "value" in item


def test_esc1_and_h1_and_h2_target_the_same_template(dirty_report):
    by_id = {finding["id"]: finding for finding in dirty_report["findings"]}
    for rule in ("ESC1", "H1", "H2", "ESC4"):
        assert by_id[rule]["asset"] == "ESC4-Template"
    assert by_id["H1"]["severity"] == "CRITICAL"
    assert by_id["ESC1"]["principal"] == "Domain Users"


def test_h1_evidence_names_the_flag(dirty_report):
    h1 = next(f for f in dirty_report["findings"] if f["id"] == "H1")
    flags = next(item for item in h1["evidence"] if item["attribute"] == "flags")
    assert "CT_FLAG_IS_CA" in flags["description"]
    assert "CT_FLAG_DONOTPERSISTINDB" in flags["description"]


def test_esc6_reports_the_ca_and_the_flag(dirty_report):
    esc6 = next(f for f in dirty_report["findings"] if f["id"] == "ESC6")
    assert esc6["asset"] == "LAB-CA01-CA"
    attrs = {item["attribute"]: item for item in esc6["evidence"]}
    assert attrs["EDITF_ATTRIBUTESUBJECTALTNAME2"]["value"] == "0x40000"
    assert "294912" in attrs["EditFlags"]["value"]
    assert "EDITF_ATTRIBUTESUBJECTALTNAME2" in attrs["EditFlags"]["description"]
    assert "ESC4-Template" in attrs["enrollable_auth_templates"]["value"]


def test_h3_reports_attribute_eku(dirty_report):
    h3 = next(f for f in dirty_report["findings"] if f["id"] == "H3")
    edit = next(item for item in h3["evidence"] if item["attribute"] == "EditFlags")
    assert "EDITF_ATTRIBUTEEKU" in edit["description"]


def test_h10_explains_why_the_list_is_not_honoured(dirty_report):
    h10 = next(f for f in dirty_report["findings"] if f["id"] == "H10")
    states = " ".join(
        str(item["value"]) for item in h10["evidence"] if item["attribute"] == "effective_state"
    )
    assert "0x4" in states
    assert "only in the policy-level list" in states


def test_rule_registry_covers_esc1_to_esc17_and_h1_to_h13():
    for number in range(1, 18):
        assert f"ESC{number}" in RULE_IDS
    for number in range(1, 14):
        assert f"H{number}" in RULE_IDS
