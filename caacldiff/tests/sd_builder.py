"""Build real self-relative security descriptors for the tests.

impacket builds the bytes; caacldiff.sd parses them. The two paths are
independent, which is the point of the fixture.
"""

from __future__ import annotations

from impacket.ldap import ldaptypes
from impacket.uuid import string_to_bin

ADMIN_SID = "S-1-5-32-544"
AUTHENTICATED_USERS = "S-1-5-11"
DOMAIN_ADMINS = "S-1-5-21-100-200-300-512"
ALICE = "S-1-5-21-100-200-300-1105"
ENROLL_GUID = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
AUTOENROLL_GUID = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"


def sid(value: str) -> ldaptypes.LDAP_SID:
    built = ldaptypes.LDAP_SID()
    built.fromCanonical(value)
    return built


def basic_ace(trustee: str, mask: int, ace_type: int = 0x00, ace_flags: int = 0x00) -> ldaptypes.ACE:
    ace = ldaptypes.ACE()
    ace["AceType"] = ace_type
    ace["AceFlags"] = ace_flags
    body = ldaptypes.ACCESS_ALLOWED_ACE()
    body["Mask"] = ldaptypes.ACCESS_MASK()
    body["Mask"]["Mask"] = mask
    body["Sid"] = sid(trustee)
    ace["Ace"] = body
    return ace


def object_ace(trustee: str, mask: int, object_guid: str, ace_type: int = 0x05, ace_flags: int = 0x00) -> ldaptypes.ACE:
    ace = ldaptypes.ACE()
    ace["AceType"] = ace_type
    ace["AceFlags"] = ace_flags
    body = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE()
    body["Mask"] = ldaptypes.ACCESS_MASK()
    body["Mask"]["Mask"] = mask
    body["Flags"] = 0x01  # ACE_OBJECT_TYPE_PRESENT
    body["ObjectType"] = string_to_bin(object_guid)
    body["InheritedObjectType"] = b""
    body["Sid"] = sid(trustee)
    ace["Ace"] = body
    return ace


def build_sd(aces: list, owner: str = "S-1-5-18", group: str = "S-1-5-18", control: int = 0x8004) -> bytes:
    descriptor = ldaptypes.SR_SECURITY_DESCRIPTOR()
    descriptor["Revision"] = b"\x01"
    descriptor["Sbz1"] = b"\x00"
    descriptor["Control"] = control
    descriptor["OwnerSid"] = sid(owner)
    descriptor["GroupSid"] = sid(group)
    sacl = ldaptypes.ACL()
    sacl["AclRevision"] = 2
    sacl["Sbz1"] = 0
    sacl["Sbz2"] = 0
    sacl.aces = []
    descriptor["Sacl"] = sacl
    dacl = ldaptypes.ACL()
    dacl["AclRevision"] = 2
    dacl["Sbz1"] = 0
    dacl["Sbz2"] = 0
    dacl.aces = list(aces)
    descriptor["Dacl"] = dacl
    return descriptor.getData()


BASE_ACES = [
    basic_ace(ADMIN_SID, 0x00000001),  # ManageCA
    basic_ace(AUTHENTICATED_USERS, 0x00000002 | 0x00000100 | 0x00000200),  # Officer + Read + Enroll
    basic_ace(DOMAIN_ADMINS, 0x00000001 | 0x00000002 | 0x00000004 | 0x00000008 | 0x00000100 | 0x00000200),
]

EXTRA_REGISTRY_ACE = basic_ace(ALICE, 0x00000001)


def registry_blob(extra: bool = False, header: bytes = b"\xde\xad\xbe\xef\x00\x00\x00\x00") -> bytes:
    aces = list(BASE_ACES)
    if extra:
        aces.append(EXTRA_REGISTRY_ACE)
    return header + build_sd(aces)


def ad_blob(extra: bool = False) -> bytes:
    aces = list(BASE_ACES)
    if extra:
        aces.append(EXTRA_REGISTRY_ACE)
    return build_sd(aces)
