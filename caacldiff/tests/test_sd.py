"""Binary descriptor parsing, including the non-standard registry header."""

from sd_builder import ALICE, ENROLL_GUID, build_sd, basic_ace, object_ace

from caacldiff.sd import (
    SecurityDescriptorError,
    find_sd_offset,
    parse_sddl,
    parse_security_descriptor,
)


def test_wrapped_descriptor_is_found_at_offset_eight(registry_clean):
    offset, parsed = find_sd_offset(registry_clean)
    # registry_clean has the 8-byte fake wrapper, so this one is 8.
    assert offset == 8
    assert parsed["prefix_bytes"] == 8
    assert parsed["revision"] == 1
    assert parsed["self_relative"] is True


def test_unwrapped_descriptor_is_offset_zero(ad_clean):
    offset, parsed = find_sd_offset(ad_clean)
    assert offset == 0
    assert len(parsed["aces"]) == 3


def test_aces_keep_sid_mask_type_and_object_type(ad_clean):
    parsed = parse_security_descriptor(ad_clean)
    by_sid = {ace["trustee_sid"]: ace for ace in parsed["aces"]}
    assert ALICE not in by_sid
    enroll = by_sid["S-1-5-11"]
    assert enroll["mask"] == 0x00000302
    assert enroll["type"] == "allow"
    assert enroll["object_type"] is None


def test_wrapped_descriptor_reports_the_offset_found(registry_with_alice):
    parsed = parse_security_descriptor(registry_with_alice)
    assert parsed["offset"] == 8
    assert parsed["prefix_bytes"] == 8
    assert parsed["dacl"]["ace_count"] == 4
    assert parsed["candidates"] == [8]


def test_extra_ace_is_visible_after_the_wrapper(registry_with_alice):
    parsed = parse_security_descriptor(registry_with_alice)
    alice = [ace for ace in parsed["aces"] if ace["trustee_sid"] == ALICE]
    assert len(alice) == 1
    assert alice[0]["mask"] == 0x00000001
    assert alice[0]["type"] == "allow"


def test_huge_prefix_is_scanned_not_assumed(registry_clean):
    wrapped = b"\x00" * 64 + b"\x01\x00\x04\x80" + registry_clean[8 + 4 :]
    parsed = parse_security_descriptor(wrapped)
    assert parsed["offset"] >= 64


def test_garbage_raises_a_clear_error():
    try:
        find_sd_offset(b"\x00" * 128)
    except SecurityDescriptorError as exc:
        assert "no self-relative SECURITY_DESCRIPTOR" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("garbage parsed as a descriptor")


def test_sddl_parse_returns_the_same_ace_shape():
    sddl = (
        "O:BAG:BAD:(A;;0x1;;;S-1-5-21-100-200-300-1105)"
        "(OA;;CR;0e10c968-78fb-11d2-90d4-00c04f79dc55;;S-1-5-11)"
        "(D;;0x1;;;S-1-1-0)"
    )
    aces = parse_sddl(sddl)
    assert len(aces) == 3
    assert aces[0]["trustee_sid"] == ALICE
    assert aces[0]["mask"] == 0x1
    assert aces[1]["object_type"] == ENROLL_GUID
    assert aces[1]["mask"] == 0x00000100
    assert aces[2]["type"] == "deny"


def test_inherited_flags_are_decoded():
    raw = build_sd([basic_ace(ALICE, 0x1, ace_flags=0x10)])
    parsed = parse_security_descriptor(raw)
    assert parsed["aces"][0]["inherited"] is True
    assert parsed["aces"][0]["inherit_only"] is False


def test_object_ace_without_object_type_still_parses():
    # A native AD extended-right ACE always carries the GUID flag; this guards
    # the parser against a malformed or minimal object ACE.
    ace = object_ace(ALICE, 0x100, ENROLL_GUID)
    ace["Ace"]["Flags"] = 0
    ace["Ace"]["ObjectType"] = b""
    raw = build_sd([ace])
    parsed = parse_security_descriptor(raw)
    assert parsed["aces"][0]["object_type"] is None
    assert parsed["aces"][0]["trustee_sid"] == ALICE
