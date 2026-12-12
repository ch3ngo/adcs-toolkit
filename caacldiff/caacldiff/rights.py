"""CA access-mask decoding.

The CA security descriptor does not use file or AD-object rights in its low
bits. [MS-CSRA] 3.1.1.7 (Permissions) defines the six CA roles in the same
ACCESS_MASK word:

    Read              0x00000100
    Enroll            0x00000200
    Officer           0x00000002   (ManageCertificates)
    Administrator     0x00000001   (ManageCA)
    Auditor           0x00000004
    Operator          0x00000008

Those six values are verified against the current learn.microsoft.com copy of
MS-CSRA 3.1.1.7 (checked 01/12/2026). MS-CSRA also states that Enroll,
Officer and Administrator imply Read. The standard security-descriptor bits
(Delete, ReadControl, WriteDac, WriteOwner) and the generic bits are decoded
separately; a bit outside those sets is reported as UNKNOWN, never named.
"""

from __future__ import annotations

# (bit, short name, description) in display order.
CA_ACCESS_BITS = (
    (0x00000001, "ManageCA", "CA Administrator"),
    (0x00000002, "ManageCertificates", "Officer"),
    (0x00000004, "Auditor", "Auditor"),
    (0x00000008, "Operator", "Operator"),
    (0x00000100, "Read", "Read"),
    (0x00000200, "Enroll", "Enroll"),
)

CA_ACCESS_MASK = 0
for _bit, _name, _description in CA_ACCESS_BITS:
    CA_ACCESS_MASK |= _bit

STANDARD_BITS = (
    (0x00010000, "Delete"),
    (0x00020000, "ReadControl"),
    (0x00040000, "WriteDac"),
    (0x00080000, "WriteOwner"),
    (0x01000000, "Synchronize"),
    (0x00100000, "MaximumAllowed"),
)

GENERIC_BITS = (
    (0x10000000, "GenericAll"),
    (0x80000000, "GenericRead"),
    (0x40000000, "GenericWrite"),
    (0x20000000, "GenericExecute"),
)

_CA_NAMES = {bit: name for bit, name, _ in CA_ACCESS_BITS}
_STANDARD_NAMES = dict(STANDARD_BITS)
_GENERIC_NAMES = dict(GENERIC_BITS)

# GENERIC_ALL / GENERIC_READ imply the CA roles. GENERIC_WRITE and
# GENERIC_EXECUTE do not map onto a CA role bit in MS-CSRA, so they are only
# reported by name.
_GENERIC_IMPLIED = {
    0x10000000: tuple(name for _, name, _ in CA_ACCESS_BITS),
    0x80000000: ("Read",),
}


def decode_mask(mask: int) -> dict:
    """Return named rights, implied rights and any unknown bits."""
    mask = int(mask or 0)
    names: list[str] = []
    implied: list[str] = []

    for bit, name in _GENERIC_NAMES.items():
        if mask & bit:
            names.append(name)
            for extra in _GENERIC_IMPLIED.get(bit, ()):
                if extra not in names and extra not in implied:
                    implied.append(extra)

    for bit, name, _description in CA_ACCESS_BITS:
        if mask & bit and name not in names:
            names.append(name)

    if mask & 0x00000001 or mask & 0x00000002 or mask & 0x00000200:
        if "Read" not in names and "Read" not in implied:
            implied.append("Read")

    for bit, name in _STANDARD_NAMES.items():
        if mask & bit and name not in names:
            names.append(name)

    known = CA_ACCESS_MASK | 0x00000010  # 0x10 is reserved by MS-CSRA
    for bit, _name in STANDARD_BITS:
        known |= bit
    for bit, _name in GENERIC_BITS:
        known |= bit

    unknown_bits = mask & ~known
    return {
        "mask": mask,
        "hex": f"0x{mask:08x}",
        "rights": names,
        "implied": [name for name in implied if name not in names],
        "unknown_bits": f"0x{unknown_bits:08x}" if unknown_bits else None,
        "has_unknown": bool(unknown_bits),
    }


def right_names(mask: int) -> list[str]:
    """Flattened list: granted plus implied names, no duplicates, ordered."""
    decoded = decode_mask(mask)
    names = list(decoded["rights"])
    for name in decoded["implied"]:
        if name not in names:
            names.append(name)
    if decoded["unknown_bits"]:
        names.append(f"UNKNOWN({decoded['unknown_bits']})")
    return names


__all__ = [
    "CA_ACCESS_BITS",
    "CA_ACCESS_MASK",
    "GENERIC_BITS",
    "STANDARD_BITS",
    "decode_mask",
    "right_names",
]
