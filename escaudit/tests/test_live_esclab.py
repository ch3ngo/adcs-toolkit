"""Regression tests against the trimmed real lab.local collection (03/12/2026).

The live H1 run collected with an SD parser that dropped every
ACCESS_ALLOWED_OBJECT_ACE, so the stored document has no Enroll grant at all
and named ``alice@lab.local`` as the only extra principal. ESC1 and ESC4 both
stayed silent. The fixture restores the four Enroll object ACEs that the lab
ACL dumps prove (provenance in ``_fixture`` inside the JSON) and keeps the
live UPN principal spelling, so these tests exercise both fixes together.
"""

from __future__ import annotations

import copy
import json
import os

import pytest

from escaudit.acl import Acl, low_priv_principals, parse_sddl
from escaudit.analyze import analyze
from escaudit.model import Document

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
LIVE = os.path.join(FIXTURES, "live_esclab.json")

STOCK_CA_TEMPLATES = {"CA", "SubCA", "CrossCA"}
ENROLL_GUID = "0e10c968-78fb-11d2-90d4-00c04f79dc55"

# Real DACL from the ESC4 event on CA01 (evidence/03-attacks/esc4/events/
# esc4-security.json, record 11575, lab notes, not published), shortened to the two Domain Users ACEs.
REAL_ESC4_SDDL = (
    "D:AI"
    "(OA;;CR;0e10c968-78fb-11d2-90d4-00c04f79dc55;;"
    "S-1-5-21-1111111111-2222222222-3333333333-513)"
    "(A;;LCRPLORC;;;S-1-5-21-1111111111-2222222222-3333333333-513)"
)


def load_live() -> Document:
    return Document.load(LIVE)


def findings(report: dict, rule_id: str) -> list[dict]:
    return [f for f in report["findings"] if f["id"] == rule_id]


def assets(report: dict, rule_id: str) -> set[str]:
    return {f["asset"] for f in findings(report, rule_id)}


def test_live_esc1_fires_on_esc1_san_and_renewal_template():
    report = analyze(load_live(), source=LIVE)
    assert assets(report, "ESC1") == {"ESC1-SAN", "H6-RenewalFlags"}


def test_live_esc1_names_alice_not_the_upn():
    report = analyze(load_live(), source=LIVE)
    esc1 = findings(report, "ESC1")
    principals = {f["principal"] for f in esc1}
    assert principals == {"alice"}


def test_live_esc4_fires_on_the_writable_template():
    report = analyze(load_live(), source=LIVE)
    (finding,) = findings(report, "ESC4")
    assert finding["asset"] == "ESC4-Writable"
    assert finding["principal"] == "alice"
    assert finding["severity"] == "HIGH"


def test_live_h1_does_not_flag_the_stock_ca_templates():
    report = analyze(load_live(), source=LIVE)
    assert assets(report, "H1").isdisjoint(STOCK_CA_TEMPLATES)


def test_live_esc2_does_not_flag_unenrollable_stock_templates():
    report = analyze(load_live(), source=LIVE)
    assert assets(report, "ESC2").isdisjoint(STOCK_CA_TEMPLATES)


def test_upn_principal_matches_the_samaccountname_ace():
    # low_priv_inferred=False isolates the name-matching fix: only the
    # document's own principal (alice@lab.local) may be evaluated.
    document = Document.load(LIVE)
    document.set_low_priv_inference(False)
    report = analyze(document, source=LIVE)
    assert assets(report, "ESC1") == {"ESC1-SAN", "H6-RenewalFlags"}
    assert assets(report, "ESC4") == {"ESC4-Writable"}


def test_without_inference_and_without_principal_the_old_blind_spot_returns():
    data = json.loads(open(LIVE, encoding="utf-8").read())
    data["low_priv_principals"] = []
    data["low_priv_inferred"] = False
    report = analyze(Document(data), source=LIVE)
    assert assets(report, "ESC1") == set()
    assert assets(report, "ESC4") == set()


def test_inference_adds_the_concrete_account_but_not_admins():
    document = load_live()
    names = {p["name"] for p in document.low_priv}
    assert "alice" in names
    assert "Domain Admins" not in names


def test_concrete_principal_inference_skips_tier0_and_non_identities():
    principals = low_priv_principals(
        infer_from=[
            {"trustee": "alice", "trustee_sid": "S-1-5-21-1-2-3-1103"},
            {"trustee": "Domain Admins", "trustee_sid": "S-1-5-21-1-2-3-512"},
            {"trustee": "Cert Publishers", "trustee_sid": "S-1-5-21-1-2-3-517"},
            {"trustee": "CA01$", "trustee_sid": "S-1-5-21-1-2-3-1106"},
            {"trustee": "CREATOR OWNER", "trustee_sid": "S-1-3-0"},
            {"trustee": "SELF", "trustee_sid": "S-1-5-10"},
            {"trustee": "Authenticated Users", "trustee_sid": "S-1-5-11"},
        ]
    )
    names = {p["name"] for p in principals}
    assert "alice" in names
    for skipped in ("Domain Admins", "Cert Publishers", "CA01$", "CREATOR OWNER", "SELF"):
        assert skipped not in names


def test_real_esc4_sddl_yields_enroll_for_domain_users():
    acl = Acl(parse_sddl(REAL_ESC4_SDDL))
    domain_users = {"name": "Domain Users", "sid": None, "rid": 513}
    assert acl.grants("enroll", [domain_users]) == ["Domain Users"]
    # 0x20094 is read-only: it must not be reported as a write path.
    assert acl.grants("write_property", [domain_users]) == []


def test_object_ace_binary_parsing_keeps_enroll():
    ldaptypes = pytest.importorskip("impacket.ldap.ldaptypes")
    uuid = pytest.importorskip("impacket.uuid")
    from escaudit.collect.sd import binary_sd_to_aces

    body = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE()
    body["Mask"] = ldaptypes.ACCESS_MASK()
    body["Mask"]["Mask"] = 0x100
    body["Flags"] = 1  # ACE_OBJECT_TYPE_PRESENT
    body["ObjectType"] = uuid.string_to_bin(ENROLL_GUID)
    body["InheritedObjectType"] = b""
    sid = ldaptypes.LDAP_SID()
    sid.fromCanonical("S-1-5-21-1-2-3-513")
    body["Sid"] = sid

    ace = ldaptypes.ACE()
    ace["AceType"] = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_TYPE  # 5
    ace["AceFlags"] = 0
    ace["Ace"] = body

    acl = ldaptypes.ACL()
    acl["AclRevision"] = 2
    acl["Sbz1"] = 0
    acl["Sbz2"] = 0
    acl.aces = [ace]

    sd = ldaptypes.SR_SECURITY_DESCRIPTOR()
    sd["Revision"] = b"\x01"
    sd["Sbz1"] = b"\x00"
    sd["Control"] = 0x8004
    sd["OwnerSid"] = b""
    sd["GroupSid"] = b""
    sd["Sacl"] = b""
    sd["Dacl"] = acl

    (parsed,) = binary_sd_to_aces(sd.getData())
    assert parsed["type"] == "allow"
    assert parsed["mask"] == 0x100
    assert parsed["object_type"].lower() == ENROLL_GUID
    assert Acl([parsed]).grants(
        "enroll", [{"name": "Domain Users", "sid": "S-1-5-21-1-2-3-513"}]
    ) == ["Domain Users"]
