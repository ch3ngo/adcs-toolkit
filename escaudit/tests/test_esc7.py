"""ESC7 with a raw CA access mask (the shape a real LDAP collection gives)."""

import copy
import json
import os

from escaudit.analyze import analyze
from escaudit.model import Document

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def _document_with_ca_ace(mask):
    with open(os.path.join(FIXTURES, "clean_ca.json"), encoding="utf-8") as handle:
        data = json.load(handle)
    data = copy.deepcopy(data)
    data["cas"][0]["aces"].append(
        {
            "type": "allow",
            "trustee": "Domain Users",
            "trustee_sid": "S-1-5-21-1111111111-2222222222-3333333333-513",
            "mask": mask,
            "object_type": None,
        }
    )
    return Document(data)


def test_manage_ca_mask_is_reported_with_the_unverified_note():
    report = analyze(_document_with_ca_ace(0x00000001))
    esc7 = [f for f in report["findings"] if f["id"] == "ESC7"]
    assert len(esc7) == 1
    assert esc7[0]["severity"] == "CRITICAL"
    assert esc7[0]["principal"] == "Domain Users"
    assert any("UNVERIFIED" in item for item in esc7[0]["preconditions_unmet"])


def test_generic_all_on_the_ca_is_manage_ca():
    report = analyze(_document_with_ca_ace(0x10000000))
    esc7 = [f for f in report["findings"] if f["id"] == "ESC7"]
    assert len(esc7) == 1
    assert esc7[0]["severity"] == "CRITICAL"


def test_officer_only_is_medium():
    report = analyze(_document_with_ca_ace(0x00000002))
    esc7 = [f for f in report["findings"] if f["id"] == "ESC7"]
    assert len(esc7) == 1
    assert esc7[0]["severity"] == "MEDIUM"
    assert any("officer-only" in item for item in esc7[0]["preconditions_unmet"])


def test_read_only_mask_produces_nothing():
    report = analyze(_document_with_ca_ace(0x00020000))
    assert [f for f in report["findings"] if f["id"] == "ESC7"] == []
