"""The four findings plus the clean case, all from the JSON-mocked LDAP."""

import copy

from oidlink.analyze import analyze
from oidlink.collect import load_certlog

OID1 = "1.3.6.1.4.1.311.21.8.100.200"
OID2 = "1.3.6.1.4.1.311.21.8.300.400"
OID3 = "1.3.6.1.4.1.311.21.1"
OID4 = "1.3.6.1.4.1.311.21.8.500.600"
OID5 = "1.3.6.1.4.1.311.21.8.700.800"


def _kinds(report):
    return [finding["kind"] for finding in report["findings"]]


def test_clean_fixture_has_no_findings(clean_report):
    assert clean_report["findings"] == []
    assert clean_report["summary"]["total"] == 0
    assert clean_report["ca"]["ca_certificate_policy_oids"] == [OID3]


def test_vulnerable_fixture_has_exactly_the_four_kinds(vulnerable_report):
    counts = vulnerable_report["summary"]["by_kind"]
    assert counts == {
        "esc13_link": 3,
        "link_on_emitted_oid": 1,
        "nonempty_link_group": 1,
        "template_0x20000_selectable_policy": 1,
    }
    assert vulnerable_report["summary"]["total"] == 6


def test_esc13_baseline_finding(vulnerable_report):
    finding = next(
        item for item in vulnerable_report["findings"] if item["kind"] == "esc13_link" and item["template"] == "ESC13Template"
    )
    assert finding["severity"] == "HIGH"
    assert finding["oid"] == OID1
    assert finding["group_name"] == "ESC13-Admins"
    assert finding["group_members"] == 0
    assert finding["enrollable_by"] == ["Authenticated Users"]
    assert finding["published"] is True
    assert finding["client_auth"] is True
    assert finding["emits_by_default"] is True


def test_0x20000_template_is_selectable_not_emitted_by_default(vulnerable_report):
    finding = next(
        item
        for item in vulnerable_report["findings"]
        if item["kind"] == "template_0x20000_selectable_policy"
    )
    assert finding["template"] == "SelectablePolicyTemplate"
    assert finding["oids"] == [OID2]
    assert finding["selectable"] is True
    assert finding["emits_by_default"] is False
    assert finding["enrollable_by"] == ["Domain Users"]


def test_esc13_on_the_0x20000_template_is_marked_not_emitted_by_default(vulnerable_report):
    finding = next(
        item
        for item in vulnerable_report["findings"]
        if item["kind"] == "esc13_link" and item["template"] == "SelectablePolicyTemplate"
    )
    assert finding["oid"] == OID2
    assert finding["emits_by_default"] is False


def test_link_on_ca_certificate_policy_is_amplification(vulnerable_report):
    finding = next(item for item in vulnerable_report["findings"] if item["kind"] == "link_on_emitted_oid")
    assert finding["oid"] == OID3
    assert finding["reasons"] == ["ca_certificate"]
    assert finding["emitted_by"]["ca_certificate"] is True
    assert finding["group_name"] == "CA-Policy-Admins"


def test_nonempty_link_group_is_reported(vulnerable_report):
    finding = next(item for item in vulnerable_report["findings"] if item["kind"] == "nonempty_link_group")
    assert finding["group_name"] == "ESC13-NonEmpty"
    assert finding["group_members"] == 2
    assert finding["group_scope"] == "Universal"
    assert finding["scope_ok"] is True
    assert finding["oids"] == [OID4]
    assert "NonEmptyGroupTemplate" in finding["templates"]


def test_non_enrollable_template_does_not_produce_esc13(vulnerable_report):
    templates = {finding.get("template") for finding in vulnerable_report["findings"] if finding["kind"] == "esc13_link"}
    assert "NonEnrollableTemplate" not in templates
    inventory = {item["name"]: item for item in vulnerable_report["templates"]}
    assert inventory["NonEnrollableTemplate"]["linked_policy_oids"] == [OID5]
    assert inventory["NonEnrollableTemplate"]["enrollable_by"] == []


def test_ra_policy_is_inventoried_but_is_not_an_esc13_issue(vulnerable_report):
    inventory = {item["name"]: item for item in vulnerable_report["templates"]}
    assert inventory["User"]["ra_policy_oids"] == [OID1]
    assert inventory["User"]["policy_oids"] == []
    assert not any(
        finding["kind"] == "esc13_link" and finding.get("template") == "User"
        for finding in vulnerable_report["findings"]
    )


def test_certlog_emitted_oid_without_a_template_is_flagged(vulnerable_document, tmp_path):
    document = copy.deepcopy(vulnerable_document)
    document["ca"]["ca_certificates"] = []  # no CA certificate source
    document["templates"] = [template for template in document["templates"] if template["name"] != "User"]
    for oid in document["oids"]:
        if oid["oid"] != OID3:
            oid["link_group"] = None
    path = tmp_path / "certlog.jsonl"
    path.write_text(
        '{"request_id": 7, "cert": {"policies": ["' + OID3 + '"]}}\n',
        encoding="utf-8",
    )
    report = analyze(document, certlog=load_certlog(str(path)))
    finding = next(item for item in report["findings"] if item["kind"] == "link_on_emitted_oid")
    assert finding["reasons"] == ["issued_certificates"]
    assert finding["emitted_by"]["issued_certificates"] == 1
    assert finding["emitted_by"]["templates"] == []


def test_extra_principal_can_be_enrollable(vulnerable_document):
    document = copy.deepcopy(vulnerable_document)
    for template in document["templates"]:
        if template["name"] == "User":
            template["aces"] = [
                {
                    "type": "allow",
                    "trustee_sid": "S-1-5-21-100-200-300-1105",
                    "mask": 0x100,
                    "object_type": "0e10c968-78fb-11d2-90d4-00c04f79dc55",
                }
            ]
            template["policy_oids"] = [OID1]
    report = analyze(document, extra_principals=["S-1-5-21-100-200-300-1105"])
    finding = next(
        item for item in report["findings"] if item["kind"] == "esc13_link" and item["template"] == "User"
    )
    assert finding["enrollable_by"] == ["S-1-5-21-100-200-300-1105"]


def test_missing_acl_is_unassessable_not_clean(vulnerable_document):
    document = copy.deepcopy(vulnerable_document)
    for template in document["templates"]:
        if template["name"] == "ESC13Template":
            template["aces"] = []
    report = analyze(document)
    assert not any(
        finding["kind"] == "esc13_link" and finding.get("template") == "ESC13Template"
        for finding in report["findings"]
    )
    assert any(item["id"] == "template:ESC13Template" for item in report["unassessable"])


def test_missing_group_is_unassessable(vulnerable_document):
    document = copy.deepcopy(vulnerable_document)
    document["groups"] = [group for group in document["groups"] if group["name"] != "ESC13-NonEmpty"]
    report = analyze(document)
    assert not any(finding["kind"] == "nonempty_link_group" for finding in report["findings"])
    assert any(item["id"].startswith("group:") for item in report["unassessable"])


def test_certlog_loader_rejects_bad_lines(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text('{"cert": {"policies": ["1.2.3"]}}\nnot json\n{"request": 1}\n', encoding="utf-8")
    loaded = load_certlog(str(path))
    assert len(loaded["records"]) == 1
    assert len(loaded["errors"]) == 2
