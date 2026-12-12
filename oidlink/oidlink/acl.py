"""Security descriptor ACL evaluation for template enrollment rights.

Copied and trimmed from `escaudit/escaudit/acl.py` so oidlink stands
alone. The rule is the same: enrollment is an extended right (CONTROL_ACCESS
0x100) scoped to the Certificate-Enrollment GUID, or a GENERIC_ALL ACE.
"""

from __future__ import annotations

import re
from typing import Iterable

from .constants import (
    ALL_ATTRIBUTES_GUID,
    AUTOENROLL_RIGHT_GUID,
    DEFAULT_LOW_PRIV,
    ENROLLMENT_RIGHT_GUID,
    RID_DOMAIN_COMPUTERS,
    RID_DOMAIN_CONTROLLERS,
    RID_DOMAIN_USERS,
    SID_AUTHENTICATED_USERS,
    SID_EVERYONE,
)

GENERIC_ALL = 0x10000000
WRITE_DAC = 0x00040000
WRITE_OWNER = 0x00080000
WRITE_PROPERTY = 0x00000020
CONTROL_ACCESS = 0x00000100
CREATE_CHILD = 0x00000001
DELETE_CHILD = 0x00000002
DELETE = 0x00010000

RIGHT_BITS = {
    "GA": GENERIC_ALL,
    "GR": 0x80000000,
    "GW": 0x40000000,
    "GE": 0x20000000,
    "RC": 0x00020000,
    "SD": DELETE,
    "WD": WRITE_DAC,
    "WO": WRITE_OWNER,
    "RP": 0x00000010,
    "WP": WRITE_PROPERTY,
    "CC": CREATE_CHILD,
    "DC": DELETE_CHILD,
    "LC": 0x00000004,
    "DT": 0x00000040,
    "LO": 0x00000080,
    "CR": CONTROL_ACCESS,
    "AS": 0x01000000,
    "MA": 0x02000000,
    "FA": 0x001F01FF,
    "KA": 0x000F003F,
}

_ACE_RE = re.compile(r"\(([^()]*)\)")
_SID_RE = re.compile(r"^S-\d-\d+(-\d+)+$")


def parse_sddl(sddl: str | None) -> list[dict]:
    """Parse the DACL of an SDDL string into ACE dicts (six fields)."""
    aces: list[dict] = []
    for match in _ACE_RE.finditer(sddl or ""):
        parts = match.group(1).split(";")
        if len(parts) < 6:
            continue
        ace_type, flags, rights, obj_guid, _inh_guid, sid = parts[:6]
        if ace_type == "D":
            kind = "deny"
        elif ace_type in ("A", "OA", "XA", "ZA"):
            kind = "allow"
        else:
            continue
        aces.append(
            {
                "type": kind,
                "trustee_sid": sid,
                "trustee": None,
                "mask": _rights_mask(rights),
                "object_type": _guid(obj_guid),
                "inherited": "ID" in (flags or ""),
                "source": "sddl",
            }
        )
    return aces


def _rights_mask(code: str) -> int:
    code = (code or "").strip()
    if code.lower().startswith("0x"):
        try:
            return int(code, 16)
        except ValueError:
            return 0
    mask = 0
    for index in range(0, len(code) - 1, 2):
        mask |= RIGHT_BITS.get(code[index : index + 2].upper(), 0)
    return mask


def _guid(value: str | None) -> str | None:
    if not value:
        return None
    text = value.strip().lower()
    if text in ("", "-"):
        return None
    return text


def normalize_ace(ace: dict) -> dict:
    out = dict(ace)
    # The live SD parser emits ACE types such as "allow_object" and
    # "allow_object_inherited"; the SDDL parser emits "allow"/"deny". Collapse
    # them so right_names() sees the same vocabulary (wave 3 block 6 first run
    # returned zero enrollable principals because of this).
    kind = str(out.get("type") or "allow").strip().lower()
    if kind.startswith("deny"):
        out["type"] = "deny"
    elif "allow" in kind:
        out["type"] = "allow"
    else:
        out["type"] = kind
    out.setdefault("mask", 0)
    if isinstance(out["mask"], str):
        try:
            out["mask"] = int(out["mask"], 0)
        except ValueError:
            out["mask"] = 0
    out["object_type"] = _guid(out.get("object_type"))
    out.setdefault("rights", [])
    out.setdefault("source", "collector")
    return out


def right_names(ace: dict) -> set[str]:
    if ace.get("type") != "allow":
        return set()
    explicit = {str(name).lower() for name in ace.get("rights") or []}
    mask = int(ace.get("mask") or 0)
    object_type = _guid(ace.get("object_type"))
    names: set[str] = set(explicit)

    if mask & GENERIC_ALL:
        names |= {
            "generic_all",
            "write_dac",
            "write_owner",
            "write_property",
            "control_access",
            "create_child",
            "delete_child",
            "delete",
            "enroll",
            "autoenroll",
        }
    if mask & WRITE_DAC:
        names.add("write_dac")
    if mask & WRITE_OWNER:
        names.add("write_owner")
    if mask & WRITE_PROPERTY:
        names.add("write_property")
        if object_type and object_type != ALL_ATTRIBUTES_GUID:
            names.add(f"write_property:{object_type}")
    if mask & CONTROL_ACCESS:
        if object_type == ENROLLMENT_RIGHT_GUID:
            names.add("enroll")
        elif object_type == AUTOENROLL_RIGHT_GUID:
            names.add("autoenroll")
        else:
            names.add("control_access")
            if object_type:
                names.add(f"control_access:{object_type}")
            else:
                names.add("enroll")
                names.add("autoenroll")
    if mask & CREATE_CHILD:
        names.add("create_child")
    if mask & DELETE_CHILD:
        names.add("delete_child")
    if mask & DELETE:
        names.add("delete")
    return names


class Acl:
    """Effective right lookup for one object."""

    def __init__(self, aces: Iterable[dict]):
        self.aces = [normalize_ace(ace) for ace in aces if isinstance(ace, dict)]

    @classmethod
    def from_template(cls, template: dict) -> "Acl":
        aces = list(template.get("aces") or [])
        if template.get("sddl"):
            aces.extend(parse_sddl(template["sddl"]))
        return cls(aces)

    def grants(self, right: str, principals: Iterable[dict]) -> list[str]:
        right = right.lower()
        holders: list[str] = []
        for principal in principals:
            for ace in self.aces:
                if ace.get("type") != "allow":
                    continue
                if not _trustee_matches(ace, principal):
                    continue
                if right in right_names(ace):
                    holders.append(principal["name"])
                    break
        return holders

    def any_grant(self, rights: Iterable[str], principals: Iterable[dict]) -> list[str]:
        seen: list[str] = []
        for right in rights:
            for name in self.grants(right, principals):
                if name not in seen:
                    seen.append(name)
        return seen

    def sids(self) -> set[str]:
        return {ace["trustee_sid"] for ace in self.aces if ace.get("trustee_sid")}


def _trustee_matches(ace: dict, principal: dict) -> bool:
    name = ace.get("trustee")
    if name and principal.get("name") and name.strip().casefold() == principal["name"].strip().casefold():
        return True
    sid = ace.get("trustee_sid") or ""
    if principal.get("sid") and sid and sid.casefold() == principal["sid"].casefold():
        return True
    rid = principal.get("rid")
    if rid and sid and sid.endswith(f"-{rid}"):
        return True
    if principal.get("name") == "Everyone" and sid == SID_EVERYONE:
        return True
    if principal.get("name") == "Authenticated Users" and sid == SID_AUTHENTICATED_USERS:
        return True
    return False


def low_priv_principals(extra_names: Iterable[str] | None = None) -> list[dict]:
    principals = [dict(entry) for entry in DEFAULT_LOW_PRIV]
    for name in extra_names or []:
        if not any(entry["name"].casefold() == name.casefold() for entry in principals):
            principal = {"name": name, "sid": None}
            if _SID_RE.match(name):
                principal["sid"] = name
            principals.append(principal)
    return principals


def enrollable_by(template: dict, extra_principals: Iterable[str] | None = None) -> list[str]:
    """Principals among the low-priv defaults that hold Enroll or AutoEnroll."""
    principals = low_priv_principals(extra_principals)
    acl = Acl.from_template(template)
    return acl.any_grant(("enroll", "autoenroll"), principals)


__all__ = [
    "Acl",
    "RIGHT_BITS",
    "enrollable_by",
    "low_priv_principals",
    "parse_sddl",
    "right_names",
]
