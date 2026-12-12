"""Windows security identifier (SID) helpers.

Two places in AD CS carry a SID:

* the certificate extension ``1.3.6.1.4.1.311.25.2`` (NTDS object SID), whose
  value is a DER OCTET STRING wrapping the binary SID;
* the SAN URL form ``tag:microsoft.com,2022-09-14:sid:S-1-5-21-...`` which
  encodes the SID as text and is used for strong certificate mapping.
"""

from __future__ import annotations

import re
from typing import Final

SID_URL_PREFIX: Final = "tag:microsoft.com,2022-09-14:sid:"
SID_TEXT_RE: Final = re.compile(r"^[Ss]-\d+-\d+(-\d+)+$")
MAX_SUBAUTHORITIES: Final = 15


class SidError(ValueError):
    """Raised when a byte string or text cannot be a SID."""


def decode_sid(data: bytes | bytearray | memoryview) -> str:
    """Decode a binary SID (``S-1-5-21-...``) to its text form."""
    raw = bytes(data)
    if len(raw) < 8:
        raise SidError(f"SID too short: {len(raw)} bytes")
    revision = raw[0]
    count = raw[1]
    if count > MAX_SUBAUTHORITIES:
        raise SidError(f"SID sub-authority count out of range: {count}")
    expected = 8 + count * 4
    if len(raw) < expected:
        raise SidError(f"SID truncated: expected {expected} bytes, got {len(raw)}")
    authority = int.from_bytes(raw[2:8], "big")
    parts = [f"S-{revision}-{authority}"]
    for index in range(count):
        offset = 8 + index * 4
        parts.append(str(int.from_bytes(raw[offset : offset + 4], "little")))
    return "-".join(parts)


def try_decode_sid(data: bytes | bytearray | memoryview | None) -> str | None:
    """Decode a SID, returning ``None`` instead of raising."""
    if not data:
        return None
    try:
        return decode_sid(data)
    except (SidError, ValueError):
        return None


def encode_sid(value: str) -> bytes:
    """Encode a text SID to its binary form (used by the fixture generator)."""
    if not SID_TEXT_RE.match(value):
        raise SidError(f"not a SID: {value!r}")
    parts = value.split("-")
    revision = int(parts[1])
    authority = int(parts[2])
    subauthorities = [int(part) for part in parts[3:]]
    if len(subauthorities) > MAX_SUBAUTHORITIES:
        raise SidError("too many sub-authorities")
    raw = bytes([revision, len(subauthorities)]) + authority.to_bytes(6, "big")
    return raw + b"".join(sub.to_bytes(4, "little") for sub in subauthorities)


def is_sid_text(value: str) -> bool:
    return bool(SID_TEXT_RE.match(value.strip()))


def parse_sid_url(value: str) -> str | None:
    """Return the SID out of a ``tag:microsoft.com,2022-09-14:sid:`` URL."""
    text = value.strip()
    if text.lower().startswith(SID_URL_PREFIX):
        candidate = text[len(SID_URL_PREFIX) :].strip()
        return candidate if is_sid_text(candidate) else None
    return None


def der_octet_string(data: bytes) -> bytes:
    """Wrap bytes in a DER OCTET STRING (short and long form lengths)."""
    length = len(data)
    if length < 0x80:
        header = bytes([0x04, length])
    elif length <= 0xFF:
        header = bytes([0x04, 0x81, length])
    elif length <= 0xFFFF:
        header = bytes([0x04, 0x82]) + length.to_bytes(2, "big")
    else:
        header = bytes([0x04, 0x83]) + length.to_bytes(3, "big")
    return header + data


def unwrap_octet_string(data: bytes) -> bytes | None:
    """If *data* is a DER OCTET STRING, return its content, else ``None``."""
    raw = bytes(data)
    if len(raw) < 2 or raw[0] != 0x04:
        return None
    length_byte = raw[1]
    if length_byte < 0x80:
        length = length_byte
        header = 2
    else:
        count = length_byte & 0x7F
        if count == 0 or count > 4 or len(raw) < 2 + count:
            return None
        length = int.from_bytes(raw[2 : 2 + count], "big")
        header = 2 + count
    if len(raw) < header + length:
        return None
    return raw[header : header + length]
