"""Decoder and ACL unit tests."""

from escaudit.acl import Acl, low_priv_principals, parse_sddl, right_names
from escaudit.constants import (
    EDITF_ATTRIBUTESUBJECTALTNAME2,
    EDIT_FLAGS,
    ENROLLMENT_FLAGS,
    NAME_FLAGS,
    TEMPLATE_FLAGS,
    as_int,
    decode_mask,
)


def test_template_flags_named_bits():
    assert decode_mask(0x80, TEMPLATE_FLAGS) == ["CT_FLAG_IS_CA"]
    assert decode_mask(0x800, TEMPLATE_FLAGS) == ["CT_FLAG_IS_CROSS_CA"]
    assert decode_mask(0x1000, TEMPLATE_FLAGS) == ["CT_FLAG_DONOTPERSISTINDB"]
    assert decode_mask(0x1080, TEMPLATE_FLAGS) == [
        "CT_FLAG_IS_CA",
        "CT_FLAG_DONOTPERSISTINDB",
    ]


def test_unknown_bits_are_rendered_not_guessed():
    assert decode_mask(0x20, TEMPLATE_FLAGS) == ["BIT_0x00000020"]
    assert decode_mask(0x20 | 0x80, TEMPLATE_FLAGS) == ["CT_FLAG_IS_CA", "BIT_0x00000020"]


def test_enrollment_and_name_flags():
    assert decode_mask(0x80000, ENROLLMENT_FLAGS) == ["CT_FLAG_NO_SECURITY_EXTENSION"]
    assert decode_mask(0x4000, ENROLLMENT_FLAGS) == ["CT_FLAG_NOREVOCATIONINFOINISSUEDCERTS"]
    assert decode_mask(0x1, NAME_FLAGS) == ["CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT"]
    assert EDITF_ATTRIBUTESUBJECTALTNAME2 in EDIT_FLAGS
    assert decode_mask(EDITF_ATTRIBUTESUBJECTALTNAME2, EDIT_FLAGS) == [
        "EDITF_ATTRIBUTESUBJECTALTNAME2"
    ]


def test_as_int_accepts_ldap_shapes():
    assert as_int("0x1000") == 4096
    assert as_int("4096") == 4096
    assert as_int(0x1080) == 0x1080
    assert as_int(["0x80"]) == 0x80
    assert as_int(None) == 0
    assert as_int("not-a-number", default=7) == 7


def test_sddl_object_ace_maps_to_enroll():
    sddl = "D:(OA;;CR;0e10c968-78fb-11d2-90d4-00c04f79dc55;;S-1-5-21-1-2-3-513)"
    aces = parse_sddl(sddl)
    assert len(aces) == 1
    ace = aces[0]
    assert ace["type"] == "allow"
    assert ace["trustee_sid"] == "S-1-5-21-1-2-3-513"
    assert ace["object_type"] == "0e10c968-78fb-11d2-90d4-00c04f79dc55"
    assert "enroll" in right_names(ace)


def test_sddl_generic_all_implies_everything():
    aces = parse_sddl("D:(A;;GA;;;S-1-1-0)")
    names = right_names(aces[0])
    for expected in ("generic_all", "write_dac", "write_owner", "write_property", "enroll"):
        assert expected in names


def test_deny_ace_grants_nothing():
    aces = parse_sddl("D:(D;;GA;;;S-1-1-0)")
    assert right_names(aces[0]) == set()


def test_acl_matches_domain_users_by_rid():
    acl = Acl([{"type": "allow", "trustee_sid": "S-1-5-21-9-9-9-513", "mask": 0x10000000}])
    holders = acl.grants("enroll", low_priv_principals())
    assert holders == ["Domain Users"]


def test_acl_matches_by_resolved_name():
    acl = Acl([{"type": "allow", "trustee": "Authenticated Users", "mask": 0x10000000}])
    assert acl.grants("write_property", low_priv_principals()) == ["Authenticated Users"]


def test_acl_ignores_domain_admins():
    acl = Acl([{"type": "allow", "trustee_sid": "S-1-5-21-9-9-9-512", "mask": 0x10000000}])
    assert acl.grants("generic_all", low_priv_principals()) == []


def test_extra_principal_can_be_added():
    # DOMAIN\user and user@domain normalise to the account name so a finding
    # reads "alice"; the original spelling stays as a matching alias.
    principals = low_priv_principals(["LAB\\alice"])
    acl = Acl([{"type": "allow", "trustee": "LAB\\alice", "mask": 0x20}])
    assert acl.grants("write_property", principals) == ["alice"]


def test_upn_principal_matches_the_samaccountname_ace():
    principals = low_priv_principals(["alice@lab.local"])
    assert principals[-1]["name"] == "alice"
    assert principals[-1]["upn"] == "alice@lab.local"
    acl = Acl([{"type": "allow", "trustee": "alice", "mask": 0x20}])
    assert acl.grants("write_property", principals) == ["alice"]
