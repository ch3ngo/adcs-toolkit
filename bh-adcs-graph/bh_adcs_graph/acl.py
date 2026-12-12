"""Access-mask decoding and ACE queries.

escaudit does not store derived right names ("rights are derived, never
stored", SCHEMA.md 1.3), so the same derivation lives here. Deny ACEs never
grant, matching escaudit's own rule.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

from . import constants as C

_SID_RE = re.compile(r"^S-1-5-\d+-\d+-\d+-\d+-\d+$")


def sid_rid(sid: str) -> int | None:
    """Return the RID of a domain-local SID, or None."""
    if not sid or not _SID_RE.match(sid):
        return None
    try:
        return int(sid.rsplit("-", 1)[1])
    except ValueError:
        return None


def is_high_priv(sid: str | None) -> bool:
    if not sid:
        return False
    if sid in C.HIGH_PRIV_SIDS:
        return True
    rid = sid_rid(sid)
    return rid is not None and rid in C.HIGH_PRIV_RIDS


def is_noise_principal(sid: str | None, name: str | None = None) -> bool:
    """True for trustees that are not concrete identities.

    CREATOR OWNER and SELF describe "whoever owns this", not a principal an
    attacker can control in the BloodHound sense. Live run 03/12/2026
    produced ADCSESC5 edges from them.
    """
    if sid and sid in C.NOISE_SIDS:
        return True
    label = (name or "").strip().casefold()
    if label in C.NOISE_NAMES:
        return True
    if sid and sid.startswith("S-1-3-"):
        return True
    return False


def is_container_entry(obj: dict[str, Any]) -> bool:
    """True when a container record is the container itself, not a child.

    escaudit's container collection is a subtree search, so a certificate
    template also arrives labelled "Certificate Templates". Using its ACL as
    the container ACL produced a false ADCSESC5 edge from alice's GenericAll
    on ESC4-Writable (live run 03/12/2026).
    """
    label = str(obj.get("name") or obj.get("container") or "").strip().casefold()
    dn = str(obj.get("dn") or obj.get("distinguishedname") or "").strip()
    if not dn or not label:
        return True
    first = dn.split(",", 1)[0].strip()
    if not first.upper().startswith("CN="):
        return True
    return first[3:].strip().casefold() == label


def principal_kind(sid: str | None, name: str | None = None) -> str:
    """Best-effort principal class, used only for endpoint validation.

    RIDs below 1000 are built-in domain groups or computers; a trailing ``$``
    marks a computer account.
    """
    label = (name or "").strip()
    if label.endswith("$"):
        return C.KIND_COMPUTER
    rid = sid_rid(sid) if sid else None
    if rid is not None:
        if rid in (515, 516):
            return C.KIND_COMPUTER
        if rid < 1000:
            return C.KIND_GROUP
    return C.KIND_USER


def mask_bits(mask: int, object_type: str | None = None) -> list[str]:
    """Human-readable right names for one ACE."""
    bits: list[str] = []
    if mask & C.RIGHT_GENERIC_ALL:
        bits.append("generic_all")
    if mask & C.RIGHT_WRITE_DAC:
        bits.append("write_dac")
    if mask & C.RIGHT_WRITE_OWNER:
        bits.append("write_owner")
    if mask & C.RIGHT_DELETE:
        bits.append("delete")
    if mask & C.RIGHT_CREATE_CHILD:
        bits.append("create_child")
    if mask & C.RIGHT_DELETE_CHILD:
        bits.append("delete_child")
    if mask & C.RIGHT_WRITE_PROPERTY:
        suffix = f":{object_type}" if object_type else ""
        bits.append(f"write_property{suffix}")
    if mask & C.RIGHT_CONTROL_ACCESS:
        ot = (object_type or "").lower().strip("{}")
        if ot == C.ENROLL_GUID:
            bits.append("enroll")
        elif ot == C.AUTOENROLL_GUID:
            bits.append("autoenroll")
        else:
            suffix = f":{object_type}" if object_type else ""
            bits.append(f"control_access{suffix}")
    return bits


def _allows(aces: Iterable[dict[str, Any]], sid: str) -> list[dict[str, Any]]:
    out = []
    for ace in aces or []:
        if not isinstance(ace, dict):
            continue
        if str(ace.get("type", "allow")).lower() != "allow":
            continue
        if ace.get("trustee_sid") != sid:
            continue
        out.append(ace)
    return out


def grants_enroll(aces: Iterable[dict[str, Any]], sid: str) -> tuple[bool, list[str]]:
    """True when the ACE set grants Enroll (or AutoEnroll / GenericAll)."""
    rights: list[str] = []
    for ace in _allows(aces, sid):
        mask = int(ace.get("mask") or 0)
        object_type = (ace.get("object_type") or "").strip("{}").lower() or None
        if mask & C.RIGHT_GENERIC_ALL:
            rights.append("generic_all")
        if mask & C.RIGHT_CONTROL_ACCESS:
            if object_type in (None, C.ENROLL_GUID, C.AUTOENROLL_GUID):
                rights.append("autoenroll" if object_type == C.AUTOENROLL_GUID else "enroll")
    return bool(rights), sorted(set(rights))


def grants_control(
    aces: Iterable[dict[str, Any]],
    sid: str,
    write_attributes: Iterable[str] | None = None,
) -> tuple[bool, list[str]]:
    """True when the ACE set grants a right that controls the object.

    ``write_attributes`` limits which ``WriteProperty`` object types count.
    A scoped write to ``mail`` is not control of a PKI object; the default
    allowlist is the two attributes in ``constants.ESC5_WRITE_ATTRIBUTES``.
    An unscoped ``WriteProperty`` (no object type) writes every attribute and
    always counts.
    """
    allowed = (
        {str(a).strip("{}").lower() for a in write_attributes}
        if write_attributes is not None
        else set(C.ESC5_WRITE_ATTRIBUTES)
    )
    rights: list[str] = []
    for ace in _allows(aces, sid):
        mask = int(ace.get("mask") or 0)
        object_type = (ace.get("object_type") or "").strip("{}").lower() or None
        for bit, name in (
            (C.RIGHT_GENERIC_ALL, "generic_all"),
            (C.RIGHT_WRITE_DAC, "write_dac"),
            (C.RIGHT_WRITE_OWNER, "write_owner"),
            (C.RIGHT_CREATE_CHILD, "create_child"),
            (C.RIGHT_DELETE_CHILD, "delete_child"),
            (C.RIGHT_DELETE, "delete"),
        ):
            if mask & bit:
                rights.append(name)
        if mask & C.RIGHT_WRITE_PROPERTY:
            if object_type is None:
                rights.append("write_property")
            elif object_type in allowed:
                rights.append(f"write_property:{object_type}")
        if mask & C.RIGHT_CONTROL_ACCESS:
            # Enroll alone does not hand control of the object away.
            if object_type not in (None, C.ENROLL_GUID, C.AUTOENROLL_GUID):
                rights.append(f"control_access:{object_type}")
            elif object_type == C.ENROLL_GUID:
                rights.append("enroll")
            else:
                rights.append("control_access")
    controlling = sorted({r for r in rights if not r.startswith("enroll") and not r.startswith("autoenroll")})
    return bool(controlling), sorted(set(rights))


def trustee_principals(aces: Iterable[dict[str, Any]]) -> dict[str, str]:
    """Map SID -> best-known display name for every allow ACE trustee."""
    out: dict[str, str] = {}
    for ace in aces or []:
        if not isinstance(ace, dict) or not ace.get("trustee_sid"):
            continue
        if str(ace.get("type", "allow")).lower() != "allow":
            continue
        sid = ace["trustee_sid"]
        out.setdefault(sid, ace.get("trustee") or sid)
    return out
