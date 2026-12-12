"""Minimal DER reader for the Certificate Policies extension.

Only what oidlink needs: walk Certificate -> tbsCertificate -> extensions,
find 2.5.29.32, and return the policyIdentifier OIDs. No third-party
dependency, so the analysis runs without `cryptography`.
"""

from __future__ import annotations

import base64
import re

OID_CERTIFICATE_POLICIES = "2.5.29.32"

TAG_SEQUENCE = 0x30
TAG_SET = 0x31
TAG_OID = 0x06
TAG_OCTET_STRING = 0x04
TAG_BOOLEAN = 0x01
TAG_CONTEXT_0 = 0xA0
TAG_CONTEXT_3 = 0xA3
TAG_UNIQUE_ISSUER = 0x81
TAG_UNIQUE_SUBJECT = 0x82


class DerError(ValueError):
    """Malformed DER."""


def _read_tlv(data: bytes, position: int) -> tuple[int, int, int]:
    if position >= len(data):
        raise DerError(f"truncated tag at offset {position}")
    tag = data[position]
    position += 1
    if tag & 0x1F == 0x1F:
        raise DerError(f"high-tag-number form at offset {position - 1} is not supported")
    if position >= len(data):
        raise DerError("truncated length")
    first = data[position]
    position += 1
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or count > 4:
            raise DerError("unsupported DER length form")
        if position + count > len(data):
            raise DerError("truncated long length")
        length = int.from_bytes(data[position : position + count], "big")
        position += count
    else:
        length = first
    end = position + length
    if end > len(data):
        raise DerError(f"value runs past the buffer (tag 0x{tag:02x})")
    return tag, position, end


def _children(data: bytes, start: int, end: int):
    position = start
    while position < end:
        tag, value_start, value_end = _read_tlv(data, position)
        yield tag, value_start, value_end
        position = value_end


def decode_oid(raw: bytes) -> str:
    if not raw:
        raise DerError("empty OID")
    first = raw[0]
    parts = [str(first // 40), str(first % 40)]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(value))
            value = 0
    if raw[-1] & 0x80:
        raise DerError("OID ends in a continuation byte")
    return ".".join(parts)


def extract_policy_oids(cert_der: bytes) -> list[str]:
    """Return the Certificate Policies OIDs of one DER certificate.

    Returns an empty list when the certificate has no such extension. A
    malformed certificate raises DerError, so the caller can report it instead
    of silently reporting "no policies".
    """
    data = bytes(cert_der)
    tag, value_start, value_end = _read_tlv(data, 0)
    if tag != TAG_SEQUENCE:
        raise DerError("certificate is not a SEQUENCE")
    outer = list(_children(data, value_start, value_end))
    if not outer or outer[0][0] != TAG_SEQUENCE:
        raise DerError("certificate has no tbsCertificate")
    _tbs_tag, tbs_start, tbs_end = outer[0]
    fields = list(_children(data, tbs_start, tbs_end))
    index = 0
    if fields and fields[0][0] == TAG_CONTEXT_0:
        index += 1
    # serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    index += 6
    if index > len(fields):
        raise DerError("tbsCertificate is shorter than a valid certificate")
    while index < len(fields) and fields[index][0] in (TAG_UNIQUE_ISSUER, TAG_UNIQUE_SUBJECT):
        index += 1
    if index >= len(fields) or fields[index][0] != TAG_CONTEXT_3:
        return []
    _tag, ext_start, ext_end = fields[index]
    # [3] EXPLICIT wraps SEQUENCE OF Extension
    seq_tag, seq_start, seq_end = _read_tlv(data, ext_start)
    if seq_tag != TAG_SEQUENCE:
        raise DerError("[3] extensions is not a SEQUENCE")
    policies: list[str] = []
    for ext_tag, ext_value_start, ext_value_end in _children(data, seq_start, seq_end):
        if ext_tag != TAG_SEQUENCE:
            continue
        members = list(_children(data, ext_value_start, ext_value_end))
        if not members:
            continue
        oid_tag, oid_start, oid_end = members[0]
        if oid_tag != TAG_OID:
            continue
        extension_oid = decode_oid(data[oid_start:oid_end])
        if extension_oid != OID_CERTIFICATE_POLICIES:
            continue
        value_tag, value_start, value_end = members[-1]
        if value_tag != TAG_OCTET_STRING:
            raise DerError("Certificate Policies extnValue is not an OCTET STRING")
        inner = data[value_start:value_end]
        inner_tag, inner_start, inner_end = _read_tlv(inner, 0)
        if inner_tag != TAG_SEQUENCE:
            raise DerError("Certificate Policies is not a SEQUENCE")
        for _policy_tag, policy_start, policy_end in _children(inner, inner_start, inner_end):
            policy_members = list(_children(inner, policy_start, policy_end))
            if not policy_members or policy_members[0][0] != TAG_OID:
                continue
            _tag, policy_oid_start, policy_oid_end = policy_members[0]
            oid = decode_oid(inner[policy_oid_start:policy_oid_end])
            if oid not in policies:
                policies.append(oid)
    return policies


_PEM_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----",
    re.DOTALL,
)


def certificate_bytes(value) -> bytes:
    """Accept DER bytes, base64 text or PEM and return DER bytes."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    text = str(value or "").strip()
    if not text:
        raise DerError("empty certificate value")
    match = _PEM_RE.search(text)
    if match:
        text = match.group(1)
    compact = "".join(text.split())
    try:
        return base64.b64decode(compact, validate=True)
    except Exception as exc:
        raise DerError(f"certificate is neither DER bytes nor base64: {exc}") from exc


__all__ = [
    "DerError",
    "certificate_bytes",
    "decode_oid",
    "extract_policy_oids",
]
