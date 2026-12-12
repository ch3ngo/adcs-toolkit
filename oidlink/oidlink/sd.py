"""Self-relative SECURITY_DESCRIPTOR decoding.

Both copies of the CA security descriptor are serialised self-relative
descriptors (revision 1, SE_SELF_RELATIVE in the control word). The registry
value normally starts at offset 0, but the H11 notes and the T7 spec both say
the lab copy may carry a wrapper, so the parser scans for a valid descriptor
instead of assuming offset 0. The offset it used is reported.

The parser is deliberately independent of impacket: impacket is used to build
the test fixture, never to read the real blob. That keeps the tested code and
the collecting code the same path.
"""

from __future__ import annotations

import re
import struct
import uuid

SE_OWNER_DEFAULTED = 0x0001
SE_GROUP_DEFAULTED = 0x0002
SE_DACL_PRESENT = 0x0004
SE_DACL_DEFAULTED = 0x0008
SE_SACL_PRESENT = 0x0010
SE_SELF_RELATIVE = 0x8000

ACE_INHERITED = 0x10
ACE_INHERIT_ONLY = 0x08

ACE_TYPE_NAMES = {
    0x00: "allow",
    0x01: "deny",
    0x02: "audit",
    0x03: "alarm",
    0x04: "allow_compound",
    0x05: "allow_object",
    0x06: "deny_object",
    0x07: "audit_object",
    0x08: "alarm_object",
    0x09: "allow_callback",
    0x0A: "deny_callback",
    0x0B: "allow_callback_object",
    0x0C: "deny_callback_object",
    0x0D: "audit_callback",
    0x0E: "alarm_callback",
    0x0F: "audit_callback_object",
    0x10: "alarm_callback_object",
    0x11: "mandatory_label",
    0x12: "resource_attribute",
    0x13: "scoped_policy",
    0x14: "process_trust",
    0x15: "access_filter",
}

# ACE types whose body starts with ObjectFlags, then up to two GUIDs.
OBJECT_ACE_TYPES = {0x05, 0x06, 0x07, 0x08, 0x0B, 0x0C, 0x0F, 0x10}

ACCESS_ALLOWED = {0x00, 0x05, 0x09, 0x0B}
ACCESS_DENIED = {0x01, 0x06, 0x0A, 0x0C}
AUDIT = {0x02, 0x07, 0x0D, 0x0F}


class SecurityDescriptorError(ValueError):
    """The bytes do not contain a parseable self-relative descriptor."""


def find_sd_offset(data: bytes, max_prefix: int | None = None) -> tuple[int, dict]:
    """Scan for a self-relative SECURITY_DESCRIPTOR and return its offset.

    Validation is strict: revision 1, SE_SELF_RELATIVE set, every referenced
    offset inside the buffer, and a DACL whose ACE chain ends exactly at
    ``dacl_offset + AclSize``. That is enough to reject a random 0x01 byte in
    a wrapper while still finding a descriptor behind a non-standard header.
    """
    data = bytes(data)
    if len(data) < 20:
        raise SecurityDescriptorError(f"buffer is {len(data)} bytes, too short for a descriptor")
    limit = len(data) if max_prefix is None else min(len(data), max_prefix + 1)
    candidates: list[tuple[int, dict]] = []
    for offset in range(0, limit):
        parsed = _try_sd(data, offset)
        if parsed is not None:
            candidates.append((offset, parsed))
    if not candidates:
        raise SecurityDescriptorError(
            "no self-relative SECURITY_DESCRIPTOR found (revision 1 + SE_SELF_RELATIVE + exact DACL chain)"
        )
    # A real descriptor behind a wrapper is unique in practice. If a prefix
    # happens to look valid too, prefer the richest DACL, then the earliest
    # offset, and expose the alternative count for the log.
    candidates.sort(key=lambda pair: (-pair[1]["dacl"]["ace_count"], pair[0]))
    offset, parsed = candidates[0]
    parsed["candidates"] = [candidate_offset for candidate_offset, _ in candidates]
    return offset, parsed


def parse_security_descriptor(data: bytes | bytearray, offset: int | None = None) -> dict:
    """Parse a descriptor at ``offset`` or scan for one when omitted."""
    raw = bytes(data)
    if offset is None:
        offset, parsed = find_sd_offset(raw)
        return parsed
    parsed = _try_sd(raw, offset)
    if parsed is None:
        raise SecurityDescriptorError(f"no valid self-relative descriptor at offset {offset}")
    parsed["candidates"] = [offset]
    return parsed


def _try_sd(data: bytes, offset: int) -> dict | None:
    if offset < 0 or offset + 20 > len(data):
        return None
    if data[offset] != 1:
        return None
    control = struct.unpack_from("<H", data, offset + 2)[0]
    if not control & SE_SELF_RELATIVE:
        return None
    owner_off, group_off, sacl_off, dacl_off = struct.unpack_from("<IIII", data, offset + 4)
    for relative in (owner_off, group_off, sacl_off, dacl_off):
        if relative == 0:
            continue
        if relative < 20 or offset + relative >= len(data):
            return None
    if dacl_off == 0:
        return None
    dacl = _parse_acl(data, offset + dacl_off, len(data))
    if dacl is None or dacl["ace_count"] == 0 or not dacl["exact"]:
        return None

    owner_sid = _sid_to_string(data, offset + owner_off, len(data)) if owner_off else None
    group_sid = _sid_to_string(data, offset + group_off, len(data)) if group_off else None

    return {
        "offset": offset,
        "prefix_bytes": offset,
        "revision": data[offset],
        "control": control,
        "control_hex": f"0x{control:04x}",
        "self_relative": True,
        "dacl_present": bool(control & SE_DACL_PRESENT) or dacl_off != 0,
        "sacl_present": bool(control & SE_SACL_PRESENT) and sacl_off != 0,
        "owner_sid": owner_sid,
        "group_sid": group_sid,
        "dacl": dacl,
        "aces": dacl["aces"],
        "raw_length": len(data),
    }


def _parse_acl(data: bytes, offset: int, end: int) -> dict | None:
    if offset + 8 > end:
        return None
    revision = data[offset]
    size, count = struct.unpack_from("<HH", data, offset + 2)
    if size < 8 or offset + size > end:
        return None
    acl_end = offset + size
    aces: list[dict] = []
    position = offset + 8
    for _ in range(count):
        if position + 4 > acl_end:
            return None
        ace_size = struct.unpack_from("<H", data, position + 2)[0]
        if ace_size < 4 or position + ace_size > acl_end:
            return None
        aces.append(_parse_ace(data, position, ace_size))
        position += ace_size
    return {
        "revision": revision,
        "size": size,
        "ace_count": count,
        "aces": aces,
        "exact": position == acl_end,
    }


def _parse_ace(data: bytes, position: int, ace_size: int) -> dict:
    ace_type = data[position]
    ace_flags = data[position + 1]
    mask = struct.unpack_from("<I", data, position + 4)[0]
    body = position + 8
    body_end = position + ace_size
    object_type = None
    inherited_object_type = None
    trustee_sid = None

    if ace_type == 0x04:
        # ACCESS_ALLOWED_COMPOUND_ACE has a different body; do not guess.
        trustee_sid = None
    elif ace_type in OBJECT_ACE_TYPES:
        if body + 4 <= body_end:
            object_flags = struct.unpack_from("<I", data, body)[0]
            cursor = body + 4
            if object_flags & 0x01 and cursor + 16 <= body_end:
                object_type = _guid_to_string(data[cursor : cursor + 16])
                cursor += 16
            if object_flags & 0x02 and cursor + 16 <= body_end:
                inherited_object_type = _guid_to_string(data[cursor : cursor + 16])
                cursor += 16
            trustee_sid = _sid_to_string(data, cursor, body_end)
    else:
        trustee_sid = _sid_to_string(data, body, body_end)

    kind = ACE_TYPE_NAMES.get(ace_type, f"type_0x{ace_type:02x}")
    return {
        "type": kind,
        "ace_type": ace_type,
        "ace_flags": ace_flags,
        "mask": mask,
        "object_type": object_type,
        "inherited_object_type": inherited_object_type,
        "trustee_sid": trustee_sid,
        "inherited": bool(ace_flags & ACE_INHERITED),
        "inherit_only": bool(ace_flags & ACE_INHERIT_ONLY),
        "ace_size": ace_size,
    }


def _sid_to_string(data: bytes, offset: int, end: int) -> str | None:
    if offset < 0 or offset + 8 > end:
        return None
    revision = data[offset]
    count = data[offset + 1]
    size = 8 + 4 * count
    if revision != 1 or offset + size > end:
        return None
    authority = int.from_bytes(data[offset + 2 : offset + 8], "big")
    sub_authorities = [
        int.from_bytes(data[offset + 8 + 4 * index : offset + 12 + 4 * index], "little")
        for index in range(count)
    ]
    parts = ["S", "1", str(authority)]
    parts.extend(str(value) for value in sub_authorities)
    return "-".join(parts)


def _guid_to_string(raw: bytes) -> str:
    return str(uuid.UUID(bytes_le=bytes(raw)))


# --------------------------------------------------------------------------
# SDDL input (dsacls / AD export)
# --------------------------------------------------------------------------

_ACE_RE = re.compile(r"\(([^()]*)\)")

RIGHT_BITS = {
    "GA": 0x10000000,
    "GR": 0x80000000,
    "GW": 0x40000000,
    "GE": 0x20000000,
    "RC": 0x00020000,
    "SD": 0x00010000,
    "WD": 0x00040000,
    "WO": 0x00080000,
    "RP": 0x00000010,
    "WP": 0x00000020,
    "CC": 0x00000001,
    "DC": 0x00000002,
    "LC": 0x00000004,
    "DT": 0x00000040,
    "LO": 0x00000080,
    "CR": 0x00000100,
    "AS": 0x01000000,
    "MA": 0x02000000,
    "FA": 0x001F01FF,
    "KA": 0x000F003F,
}


def parse_sddl(sddl: str) -> list[dict]:
    """Parse the DACL of an SDDL string into the same ACE shape as binary."""
    aces: list[dict] = []
    for match in _ACE_RE.finditer(sddl or ""):
        parts = match.group(1).split(";")
        if len(parts) < 6:
            continue
        ace_type, flags, rights, object_guid, inherited_guid, sid = parts[:6]
        if ace_type == "D":
            kind = "deny"
        elif ace_type in ("A", "OA", "XA", "ZA"):
            kind = "allow"
        else:
            continue
        aces.append(
            {
                "type": kind,
                "ace_type": None,
                "ace_flags": _sddl_flags(flags),
                "mask": _rights_mask(rights),
                "object_type": _guid(object_guid),
                "inherited_object_type": _guid(inherited_guid),
                "trustee_sid": sid,
                "inherited": "ID" in (flags or ""),
                "inherit_only": "IO" in (flags or ""),
                "ace_size": None,
            }
        )
    return aces


def _sddl_flags(flags: str) -> int:
    value = 0
    if "OI" in (flags or ""):
        value |= 0x01
    if "CI" in (flags or ""):
        value |= 0x02
    if "NP" in (flags or ""):
        value |= 0x04
    if "IO" in (flags or ""):
        value |= ACE_INHERIT_ONLY
    if "ID" in (flags or ""):
        value |= ACE_INHERITED
    return value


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


__all__ = [
    "ACE_TYPE_NAMES",
    "SecurityDescriptorError",
    "find_sd_offset",
    "parse_sddl",
    "parse_security_descriptor",
]
