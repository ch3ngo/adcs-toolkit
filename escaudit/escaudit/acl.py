"""Security descriptor parsing and effective-right evaluation.

Two inputs are accepted:

* an SDDL string (``nTSecurityDescriptor`` as returned over LDAP), and
* a pre-decoded ACE list produced by the collector (``aces``).

The CA object's own rights (ManageCA / ManageCertificates) are not AD extended
rights, so the collector writes them as named rights on the ACE. Nothing here
guesses a CA access-mask bit.
"""

from __future__ import annotations

import re
from typing import Iterable

from .constants import (
    ALL_ATTRIBUTES_GUID,
    AUTOENROLL_RIGHT_GUID,
    ENROLLMENT_RIGHT_GUID,
    NON_PRINCIPAL_NAMES,
    NON_PRINCIPAL_SIDS,
    PRIVILEGED_RIDS,
    PRIVILEGED_SIDS,
    RID_DOMAIN_COMPUTERS,
    RID_DOMAIN_CONTROLLERS,
    RID_DOMAIN_USERS,
    SID_AUTHENTICATED_USERS,
    SID_EVERYONE,
)

# Access mask bits used by AD objects.
GENERIC_ALL = 0x10000000
GENERIC_WRITE = 0x40000000
GENERIC_READ = 0x80000000
WRITE_DAC = 0x00040000
WRITE_OWNER = 0x00080000
WRITE_PROPERTY = 0x00000020
CONTROL_ACCESS = 0x00000100
CREATE_CHILD = 0x00000001
DELETE_CHILD = 0x00000002
DELETE = 0x00010000

RIGHT_BITS = {
    "GA": GENERIC_ALL,
    "GR": GENERIC_READ,
    "GW": GENERIC_WRITE,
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

# Rights that matter for the AD CS rules.
DANGEROUS_TEMPLATE_RIGHTS = (
    "generic_all",
    "write_dac",
    "write_owner",
    "write_property",
    "control_access",
)

_ACE_RE = re.compile(r"\(([^()]*)\)")
_SID_RE = re.compile(r"^S-\d-\d+(-\d+)+$")


def parse_sddl(sddl: str | None) -> list[dict]:
    """Parse the DACL of an SDDL string into ACE dicts.

    Only ACEs with six fields are considered; SACL or malformed entries are
    skipped rather than guessed at.
    """
    aces: list[dict] = []
    for match in _ACE_RE.finditer(sddl or ""):
        parts = match.group(1).split(";")
        if len(parts) < 6:
            continue
        ace_type, flags, rights, obj_guid, inh_guid, sid = parts[:6]
        if ace_type not in ("A", "OA", "XA", "ZA"):
            # D = deny, AU = audit. Deny ACEs are recorded so a rule can see
            # them, but they never grant a right.
            if ace_type != "D":
                continue
        ace = {
            "type": "deny" if ace_type == "D" else "allow",
            "trustee_sid": sid,
            "trustee": None,
            "mask": _rights_mask(rights),
            "object_type": _guid(obj_guid),
            "inherited": "ID" in (flags or "").split(",") or "ID" in (flags or ""),
            "source": "sddl",
        }
        aces.append(ace)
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
    """Bring a collector-provided ACE into the internal shape."""
    out = dict(ace)
    out.setdefault("type", "allow")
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
    """Semantic right names held by one allow ACE."""
    if ace.get("type") != "allow":
        return set()
    explicit = {str(r).lower() for r in ace.get("rights") or []}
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
                # An unscoped CONTROL_ACCESS ACE covers every extended right,
                # which includes Enroll and AutoEnroll.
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
    """Effective right lookup for one AD object."""

    def __init__(self, aces: Iterable[dict]):
        self.aces = [normalize_ace(a) for a in aces if isinstance(a, dict)]

    @classmethod
    def from_object(cls, obj: dict) -> "Acl":
        aces = list(obj.get("aces") or [])
        if obj.get("security_descriptor"):
            aces.extend(parse_sddl(obj["security_descriptor"]))
        return cls(aces)

    def grants(self, right: str, principals: Iterable[dict]) -> list[str]:
        """Names of ``principals`` that hold ``right`` on this object."""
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

    def holders(self, predicate, principals: Iterable[dict]) -> list[str]:
        """Principals with at least one allow ACE for which ``predicate`` is true."""
        found: list[str] = []
        for principal in principals:
            for ace in self.aces:
                if ace.get("type") != "allow":
                    continue
                if not _trustee_matches(ace, principal):
                    continue
                if predicate(ace):
                    found.append(principal["name"])
                    break
        return found

    def sids(self) -> set[str]:
        return {a["trustee_sid"] for a in self.aces if a.get("trustee_sid")}


def _principal_names(principal: dict) -> set[str]:
    """Every spelling a principal may appear under in a trustee field.

    The collector stores ``alice@lab.local`` (the --principal value) and the
    ACE trustee is ``alice`` or ``LAB\\alice``. All three are the same
    identity, so matching compares the mailbox local part and the
    ``DOMAIN\\user`` local part as well as the literal name.
    """
    names: set[str] = set()
    for key in ("name", "alias", "account", "upn"):
        value = principal.get(key)
        if not isinstance(value, str) or not value.strip():
            continue
        text = value.strip()
        names.add(text.casefold())
        if "@" in text:
            names.add(text.split("@", 1)[0].casefold())
        if "\\" in text:
            names.add(text.rsplit("\\", 1)[1].casefold())
    return names


def _ace_names(ace: dict) -> set[str]:
    names: set[str] = set()
    name = ace.get("trustee")
    if isinstance(name, str) and name.strip():
        text = name.strip()
        names.add(text.casefold())
        if "@" in text:
            names.add(text.split("@", 1)[0].casefold())
        if "\\" in text:
            names.add(text.rsplit("\\", 1)[1].casefold())
    return names


def _trustee_matches(ace: dict, principal: dict) -> bool:
    if _ace_names(ace) & _principal_names(principal):
        return True
    sid = ace.get("trustee_sid") or ""
    if principal.get("sid") and sid and sid.casefold() == principal["sid"].casefold():
        return True
    rid = principal.get("rid")
    if rid and sid:
        if sid.endswith(f"-{rid}"):
            # Domain-scoped RID match. Everyone / Authenticated Users never
            # match here; they are matched by their literal SID above.
            return True
    if principal.get("name") == "Everyone" and sid == SID_EVERYONE:
        return True
    if principal.get("name") == "Authenticated Users" and sid == SID_AUTHENTICATED_USERS:
        return True
    return False


def principal_from_name(name: str) -> dict | None:
    """Normalise ``--principal`` / ``low_priv_principals`` spellings.

    ``alice@lab.local`` and ``LAB\\alice`` both become a principal named
    ``alice`` that keeps the original spelling as an alias, so a finding
    reads ``alice`` and the ACE still matches.
    """
    text = (name or "").strip()
    if not text:
        return None
    if _SID_RE.match(text):
        return {"name": text, "sid": text}
    principal: dict = {"name": text, "alias": text}
    if "@" in text:
        local, _, domain = text.partition("@")
        principal["name"] = local
        principal["upn"] = text
        principal["domain"] = domain
    elif "\\" in text:
        domain, _, local = text.partition("\\")
        principal["name"] = local
        principal["account"] = text
        principal["domain"] = domain
    return principal


def _already_listed(principal: dict, principals: list[dict]) -> bool:
    sid = (principal.get("sid") or "").casefold()
    name = (principal.get("name") or "").casefold()
    for other in principals:
        if sid and (other.get("sid") or "").casefold() == sid:
            return True
        if name and (other.get("name") or "").casefold() == name:
            return True
    return False


def _is_privileged(sid: str | None, name: str | None) -> bool:
    if sid:
        if sid in PRIVILEGED_SIDS or sid in NON_PRINCIPAL_SIDS:
            return True
        rid = _rid_of(sid)
        if rid is not None and rid in PRIVILEGED_RIDS:
            return True
        if sid.startswith("S-1-3-"):
            return True
        if sid.startswith("S-1-5-32-"):
            # A BUILTIN group that is not in PRIVILEGED_SIDS is still a
            # default principal (Users, Guests, ...), modelled by the
            # default list or irrelevant; do not report it per-ACE.
            return True
    label = (name or "").strip().casefold()
    if not label:
        return False
    if label in NON_PRINCIPAL_NAMES:
        return True
    if label.endswith("$"):
        # A machine account. Domain Computers already models the class, and
        # the CA's own account must not shadow its host's tier-0 rights.
        return True
    return False


def _rid_of(sid: str | None) -> int | None:
    if not sid or not _SID_RE.match(sid):
        return None
    try:
        return int(sid.rsplit("-", 1)[1])
    except ValueError:
        return None


def infer_principal(ace: dict) -> dict | None:
    """Principal dict for a trustee that is neither built-in nor privileged.

    This is how a live collection that names a single low-privileged user
    (alice) makes ESC1/ESC4 fire without passing ``--principal``: any ACE
    trustee that is a concrete, non-tier-0 identity is evaluated.
    """
    if not isinstance(ace, dict):
        return None
    sid = ace.get("trustee_sid") or None
    name = ace.get("trustee") or None
    if not sid and not name:
        return None
    if _is_privileged(sid, name):
        return None
    label = (name or "").strip()
    if not label and sid:
        label = sid
    return {"name": label, "sid": sid}


def low_priv_principals(
    extra_names: Iterable[str] | None = None,
    infer_from: Iterable[dict] | None = None,
) -> list[dict]:
    """Default low-privileged principals plus --principal additions.

    ``infer_from`` is an iterable of ACEs. Every trustee that is a concrete
    identity and not privileged is added too, which is the default since
    03/12/2026: a specific user account is low privileged by definition, and
    requiring ``--principal`` for every one of them hid real findings
    (live run, H1 detection, 03/12/2026).
    """
    from .constants import DEFAULT_LOW_PRIV

    principals = [dict(p) for p in DEFAULT_LOW_PRIV]
    for name in extra_names or []:
        principal = principal_from_name(name)
        if principal and not _already_listed(principal, principals):
            principals.append(principal)
    for ace in infer_from or []:
        principal = infer_principal(ace)
        if principal and not _already_listed(principal, principals):
            principals.append(principal)
    return principals


__all__ = [
    "Acl",
    "DANGEROUS_TEMPLATE_RIGHTS",
    "RIGHT_BITS",
    "infer_principal",
    "low_priv_principals",
    "parse_sddl",
    "principal_from_name",
    "right_names",
]
