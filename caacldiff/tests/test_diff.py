"""Three-way diff behaviour."""

from caacldiff.diff import ace_key, diff_aces, filter_inherited
from caacldiff.sd import parse_security_descriptor


def _aces(blob):
    return parse_security_descriptor(blob)["aces"]


def test_identical_copies_have_no_diff(ad_clean, registry_clean):
    result = diff_aces(_aces(ad_clean), _aces(registry_clean))
    assert result["has_diff"] is False
    assert result["ad_only"] == []
    assert result["registry_only"] == []
    assert result["summary"]["both"] == 3
    assert result["summary"]["ad_total"] == 3
    assert result["summary"]["registry_total"] == 3


def test_one_extra_ad_ace_is_exactly_the_diff(ad_with_alice, registry_clean, alice_sid):
    result = diff_aces(_aces(ad_with_alice), _aces(registry_clean))
    assert result["has_diff"] is True
    assert len(result["ad_only"]) == 1
    assert result["registry_only"] == []
    ace = result["ad_only"][0]
    assert ace["trustee_sid"] == alice_sid
    assert ace["mask"] == 0x00000001
    assert "ManageCA" in ace["rights"]
    assert result["summary"]["both"] == 3


def test_one_extra_registry_ace_is_exactly_the_diff(registry_with_alice, ad_clean, alice_sid):
    result = diff_aces(_aces(ad_clean), _aces(registry_with_alice))
    assert result["has_diff"] is True
    assert result["ad_only"] == []
    assert len(result["registry_only"]) == 1
    assert result["registry_only"][0]["trustee_sid"] == alice_sid


def test_mask_difference_is_a_remove_and_an_add():
    from sd_builder import ADMIN_SID, basic_ace, build_sd

    ad = parse_security_descriptor(build_sd([basic_ace(ADMIN_SID, 0x00000001)]))["aces"]
    registry = parse_security_descriptor(build_sd([basic_ace(ADMIN_SID, 0x00000002)]))["aces"]
    result = diff_aces(ad, registry)
    assert len(result["ad_only"]) == 1
    assert len(result["registry_only"]) == 1
    assert result["ad_only"][0]["mask"] == 0x1
    assert result["registry_only"][0]["mask"] == 0x2


def test_object_type_is_part_of_the_identity():
    from sd_builder import AUTHENTICATED_USERS, ENROLL_GUID, AUTOENROLL_GUID, build_sd, object_ace

    left = parse_security_descriptor(build_sd([object_ace(AUTHENTICATED_USERS, 0x100, ENROLL_GUID)]))["aces"]
    right = parse_security_descriptor(build_sd([object_ace(AUTHENTICATED_USERS, 0x100, AUTOENROLL_GUID)]))["aces"]
    assert ace_key(left[0]) != ace_key(right[0])
    result = diff_aces(left, right)
    assert len(result["ad_only"]) == 1
    assert len(result["registry_only"]) == 1


def test_duplicate_aces_are_counted_not_deduplicated():
    from sd_builder import ADMIN_SID, basic_ace, build_sd

    one = parse_security_descriptor(build_sd([basic_ace(ADMIN_SID, 0x1)]))["aces"]
    two = parse_security_descriptor(build_sd([basic_ace(ADMIN_SID, 0x1), basic_ace(ADMIN_SID, 0x1)]))["aces"]
    result = diff_aces(two, one)
    assert len(result["ad_only"]) == 1
    assert result["summary"]["both"] == 1


def test_filter_inherited_drops_only_inherited_aces():
    from sd_builder import ADMIN_SID, basic_ace, build_sd

    aces = parse_security_descriptor(
        build_sd([basic_ace(ADMIN_SID, 0x1), basic_ace("S-1-5-11", 0x1, ace_flags=0x10)])
    )["aces"]
    kept = filter_inherited(aces)
    assert len(kept) == 1
    assert kept[0]["trustee_sid"] == ADMIN_SID
