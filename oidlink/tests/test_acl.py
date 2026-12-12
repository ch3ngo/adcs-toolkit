"""ACL right evaluation. Regression for the live SD parser's ACE types."""

from oidlink.acl import enrollable_by
from oidlink.constants import ENROLLMENT_RIGHT_GUID

ALICE = "S-1-5-21-1111111111-2222222222-3333333333-1103"


def _template(ace_type: str):
    return {
        "name": "ESC13-IssuancePolicy",
        "aces": [
            {
                "type": ace_type,
                "mask": 0x100,
                "object_type": ENROLLMENT_RIGHT_GUID,
                "trustee_sid": ALICE,
            }
        ],
    }


def test_allow_object_ace_grants_enroll():
    assert enrollable_by(_template("allow_object"), [ALICE]) == [ALICE]


def test_plain_allow_ace_grants_enroll():
    assert enrollable_by(_template("allow"), [ALICE]) == [ALICE]


def test_deny_object_ace_does_not_grant():
    assert enrollable_by(_template("deny_object"), [ALICE]) == []
