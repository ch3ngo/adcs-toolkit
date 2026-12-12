"""sidext - decode and compare the AD CS SID security extension.

The extension is ``szOID_NTDS_CA_SECURITY_EXT`` (1.3.6.1.4.1.311.25.2). A real
enterprise CA writes::

    SEQUENCE {                                  -- GeneralNames
      [0] {                                     -- otherName
        OBJECT IDENTIFIER 1.3.6.1.4.1.311.25.2.1
        [0] {                                   -- explicit value
          OCTET STRING "S-1-5-..."              -- ASCII SID string
        }
      }
    }

The tool accepts PEM, DER and PFX/P12 files. ``decode`` prints the extension's
ASN.1 tree and the SID it carries; ``compare`` compares two certificates'
extension values byte for byte. Read-only, no network.

Usage::

    python -m sidext decode  cert.pfx [--password PW]
    python -m sidext compare a.pfx b.pfx [--password-a PW] [--password-b PW]
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, pkcs12

SID_EXT_OID = "1.3.6.1.4.1.311.25.2"
SID_OBJECT_OID = "1.3.6.1.4.1.311.25.2.1"

UNIVERSAL = 0
APPLICATION = 1
CONTEXT = 2
PRIVATE = 3

_CLASS_NAMES = {UNIVERSAL: "UNIV", APPLICATION: "APPL", CONTEXT: "CTX", PRIVATE: "PRIV"}
_UNIVERSAL_NAMES = {
    1: "BOOLEAN",
    2: "INTEGER",
    3: "BIT STRING",
    4: "OCTET STRING",
    5: "NULL",
    6: "OBJECT IDENTIFIER",
    10: "ENUMERATED",
    12: "UTF8String",
    13: "RELATIVE-OID",
    16: "SEQUENCE",
    17: "SET",
    18: "NumericString",
    19: "PrintableString",
    20: "TeletexString",
    22: "IA5String",
    23: "UTCTime",
    24: "GeneralizedTime",
    30: "BMPString",
}


class DerError(ValueError):
    """Raised when a buffer is not valid DER."""


@dataclass
class Tlv:
    tag_class: int
    constructed: bool
    number: int
    length: int
    value: bytes
    offset: int
    header_length: int
    children: List["Tlv"] = field(default_factory=list)

    @property
    def end(self) -> int:
        return self.offset + self.header_length + self.length

    def tag_name(self) -> str:
        if self.tag_class == UNIVERSAL:
            return _UNIVERSAL_NAMES.get(self.number, f"UNIV[{self.number}]")
        return f"{_CLASS_NAMES[self.tag_class]}[{self.number}]"


def _read_length(buf: bytes, off: int, end: int) -> Tuple[int, int]:
    if off >= end:
        raise DerError("truncated length")
    first = buf[off]
    off += 1
    if first < 0x80:
        return first, off
    count = first & 0x7F
    if count == 0:
        raise DerError("indefinite length is not DER")
    if count > 4 or off + count > end:
        raise DerError("bad length encoding")
    length = int.from_bytes(buf[off : off + count], "big")
    return length, off + count


def parse_tlv(buf: bytes, off: int = 0, end: Optional[int] = None) -> Tuple[Tlv, int]:
    """Parse one DER TLV starting at ``off`` and return (node, next_offset)."""
    if end is None:
        end = len(buf)
    start = off
    if off >= end:
        raise DerError("truncated tag")
    tag = buf[off]
    off += 1
    tag_class = tag >> 6
    constructed = bool((tag >> 5) & 1)
    number = tag & 0x1F
    if number == 0x1F:
        number = 0
        while True:
            if off >= end:
                raise DerError("truncated high tag number")
            b = buf[off]
            off += 1
            number = (number << 7) | (b & 0x7F)
            if not b & 0x80:
                break
    length, off = _read_length(buf, off, end)
    content_start = off
    content_end = off + length
    if content_end > end:
        raise DerError(
            f"length {length} at offset {start} runs past buffer end {end}"
        )
    node = Tlv(
        tag_class=tag_class,
        constructed=constructed,
        number=number,
        length=length,
        value=buf[content_start:content_end],
        offset=start,
        header_length=content_start - start,
    )
    if constructed:
        child_off = content_start
        while child_off < content_end:
            child, child_off = parse_tlv(buf, child_off, content_end)
            node.children.append(child)
    return node, content_end


def parse_all(buf: bytes) -> List[Tlv]:
    nodes: List[Tlv] = []
    off = 0
    while off < len(buf):
        node, off = parse_tlv(buf, off, len(buf))
        nodes.append(node)
    return nodes


def decode_oid(content: bytes) -> str:
    if not content:
        raise DerError("empty OID")
    first = content[0]
    parts = [first // 40, first % 40]
    value = 0
    for b in content[1:]:
        value = (value << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def tag_label(node: Tlv) -> str:
    if node.tag_class == UNIVERSAL and node.number == 4 and not node.constructed:
        text = node.value.decode("ascii", "backslashreplace")
        if _printable_sid(text):
            return f'OCTET STRING "{text}"'
        if _looks_binary_sid(node.value):
            return f"OCTET STRING (binary SID {binary_sid_to_string(node.value)})"
        return f"OCTET STRING ({len(node.value)} bytes)"
    if node.tag_class == UNIVERSAL and node.number == 6:
        try:
            return f"OBJECT IDENTIFIER {decode_oid(node.value)}"
        except DerError:
            return "OBJECT IDENTIFIER (invalid)"
    if node.tag_class == UNIVERSAL and node.number in (12, 19, 20, 22, 30):
        text = node.value.decode("utf-8", "backslashreplace")
        return f'{node.tag_name()} "{text}"'
    return node.tag_name()


def format_tree(nodes: Sequence[Tlv], indent: int = 0) -> str:
    lines: List[str] = []
    pad = "  " * indent
    for node in nodes:
        lines.append(
            f"{pad}{tag_label(node)}  len={node.length} offset={node.offset}"
        )
        if node.children:
            lines.append(format_tree(node.children, indent + 1))
    return "\n".join(lines)


def _printable_sid(text: str) -> bool:
    stripped = text.strip()
    return stripped.startswith("S-1-") and all(
        c.isdigit() or c == "-" for c in stripped[1:]
    )


def _looks_binary_sid(buf: bytes) -> bool:
    if len(buf) < 8 or buf[0] != 1:
        return False
    count = buf[1]
    return 1 <= count <= 15 and len(buf) == 8 + 4 * count


def binary_sid_to_string(buf: bytes) -> str:
    """Convert a binary SID (revision, count, 6-byte authority, 32-bit LE subs)."""
    if not _looks_binary_sid(buf):
        raise ValueError(f"not a binary SID ({len(buf)} bytes)")
    revision = buf[0]
    count = buf[1]
    authority = int.from_bytes(buf[2:8], "big")
    sub_authorities = [
        int.from_bytes(buf[8 + 4 * i : 12 + 4 * i], "little") for i in range(count)
    ]
    return "S-{}-{}-{}".format(revision, authority, "-".join(map(str, sub_authorities)))


def load_certificate(path: str, password: Optional[str] = None) -> x509.Certificate:
    data = Path(path).read_bytes()
    suffix = Path(path).suffix.lower()
    pw = password.encode() if password is not None else None
    if suffix in (".pfx", ".p12"):
        _, cert, _ = pkcs12.load_key_and_certificates(data, pw)
        if cert is None:
            raise ValueError(f"no certificate in {path}")
        return cert
    if b"-----BEGIN" in data:
        return x509.load_pem_x509_certificate(data)
    return x509.load_der_x509_certificate(data)


def get_sid_extension(cert: x509.Certificate) -> Optional[bytes]:
    """Return the raw extension value (the GeneralNames DER), or None."""
    try:
        ext = cert.extensions.get_extension_for_oid(
            x509.ObjectIdentifier(SID_EXT_OID)
        )
    except x509.ExtensionNotFound:
        return None
    if isinstance(ext.value, x509.UnrecognizedExtension):
        return ext.value.value
    return ext.value.public_bytes()  # pragma: no cover - not expected for this OID


def extension_critical(cert: x509.Certificate) -> Optional[bool]:
    try:
        ext = cert.extensions.get_extension_for_oid(
            x509.ObjectIdentifier(SID_EXT_OID)
        )
    except x509.ExtensionNotFound:
        return None
    return ext.critical


@dataclass
class SidExtension:
    raw: bytes
    tree: List[Tlv]
    format: str
    sid: Optional[str]
    object_oid: Optional[str]

    def render(self) -> str:
        lines = [
            f"extension {SID_EXT_OID} ({len(self.raw)} bytes)",
            f"format: {self.format}",
            f"sid: {self.sid if self.sid else '(not found)'}",
        ]
        if self.object_oid:
            lines.append(f"otherName type-id: {self.object_oid}")
        lines.append("ASN.1:")
        lines.append(format_tree(self.tree, indent=1))
        return "\n".join(lines)


def _walk(nodes: Sequence[Tlv]):
    for node in nodes:
        yield node
        if node.children:
            yield from _walk(node.children)


def decode_extension(raw: bytes) -> SidExtension:
    tree = parse_all(raw)
    nodes = list(_walk(tree))
    object_oid = None
    for node in nodes:
        if node.tag_class == UNIVERSAL and node.number == 6:
            try:
                oid = decode_oid(node.value)
            except DerError:
                continue
            if oid == SID_OBJECT_OID:
                object_oid = oid
                break

    sid: Optional[str] = None
    fmt = "unknown"
    if object_oid:
        fmt = "otherName / .25.2.1 + OCTET STRING"
        for node in nodes:
            if node.tag_class == UNIVERSAL and node.number == 4:
                text = node.value.decode("ascii", "ignore").strip()
                if _printable_sid(text):
                    sid = text
                    break
    elif len(tree) == 1 and tree[0].tag_class == UNIVERSAL and tree[0].number == 4:
        payload = tree[0].value
        text = payload.decode("ascii", "ignore").strip()
        if _printable_sid(text):
            fmt = "bare OCTET STRING (ASCII SID)"
            sid = text
        elif _looks_binary_sid(payload):
            fmt = "bare OCTET STRING (binary SID) - NOT the CA format"
            sid = binary_sid_to_string(payload)
        else:
            fmt = "bare OCTET STRING (unrecognised)"
    else:
        for node in nodes:
            if node.tag_class == UNIVERSAL and node.number == 4:
                text = node.value.decode("ascii", "ignore").strip()
                if _printable_sid(text):
                    fmt = "OCTET STRING with ASCII SID (no .25.2.1 OID)"
                    sid = text
                    break

    return SidExtension(
        raw=raw,
        tree=tree,
        format=fmt,
        sid=sid,
        object_oid=object_oid,
    )


@dataclass
class Comparison:
    a: Optional[SidExtension]
    b: Optional[SidExtension]
    equal: bool
    first_diff: Optional[int]

    def render(self) -> str:
        lines: List[str] = []
        for label, ext in (("A", self.a), ("B", self.b)):
            if ext is None:
                lines.append(f"{label}: no {SID_EXT_OID} extension")
            else:
                lines.append(
                    f"{label}: {ext.format}; sid={ext.sid or '(none)'}; {len(ext.raw)} bytes"
                )
        if self.a is not None and self.b is not None:
            lines.append(
                f"A hex: {self.a.raw.hex()}"
            )
            lines.append(
                f"B hex: {self.b.raw.hex()}"
            )
        if self.equal:
            lines.append("RESULT: MATCH (byte for byte)")
        elif self.first_diff is not None:
            off = self.first_diff
            lines.append(f"RESULT: DIFFERENT (first difference at offset {off})")
            lines.append(f"  A[{off}:]: {self.a.raw[off:off + 24].hex() if self.a else ''}")
            lines.append(f"  B[{off}:]: {self.b.raw[off:off + 24].hex() if self.b else ''}")
            if (
                self.a
                and self.b
                and self.a.format.startswith("otherName")
                and self.b.format.startswith("otherName")
                and self.a.object_oid == self.b.object_oid
            ):
                lines.append(
                    "  same otherName/OID structure; the OCTET STRING payload differs"
                )
        else:
            lines.append("RESULT: DIFFERENT (one side has no extension)")
        return "\n".join(lines)


def compare_extensions(raw_a: Optional[bytes], raw_b: Optional[bytes]) -> Comparison:
    a = decode_extension(raw_a) if raw_a is not None else None
    b = decode_extension(raw_b) if raw_b is not None else None
    if raw_a is None or raw_b is None:
        return Comparison(a=a, b=b, equal=raw_a is None and raw_b is None, first_diff=None)
    equal = raw_a == raw_b
    first_diff = None
    if not equal:
        for i, (x, y) in enumerate(zip(raw_a, raw_b)):
            if x != y:
                first_diff = i
                break
        if first_diff is None:
            first_diff = min(len(raw_a), len(raw_b))
    return Comparison(a=a, b=b, equal=equal, first_diff=first_diff)


def _cmd_decode(args: argparse.Namespace) -> int:
    cert = load_certificate(args.cert, args.password)
    raw = get_sid_extension(cert)
    print(f"subject: {cert.subject.rfc4514_string()}")
    print(f"issuer:  {cert.issuer.rfc4514_string()}")
    print(f"serial:  {cert.serial_number:x}")
    if raw is None:
        print(f"no {SID_EXT_OID} extension")
        return 1
    print(f"critical: {extension_critical(cert)}")
    print(decode_extension(raw).render())
    return 0


def _cmd_compare(args: argparse.Namespace) -> int:
    cert_a = load_certificate(args.cert_a, args.password_a)
    cert_b = load_certificate(args.cert_b, args.password_b)
    raw_a = get_sid_extension(cert_a)
    raw_b = get_sid_extension(cert_b)
    print(f"A subject: {cert_a.subject.rfc4514_string()}")
    print(f"B subject: {cert_b.subject.rfc4514_string()}")
    result = compare_extensions(raw_a, raw_b)
    print(result.render())
    return 0 if result.equal else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sidext",
        description="Decode and compare the AD CS SID security extension "
        "1.3.6.1.4.1.311.25.2.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_decode = sub.add_parser("decode", help="print the ASN.1 tree and SID")
    p_decode.add_argument("cert", help="certificate file (.pem, .der, .crt, .pfx, .p12)")
    p_decode.add_argument("--password", default=None, help="PFX/P12 password")
    p_decode.set_defaults(func=_cmd_decode)

    p_compare = sub.add_parser(
        "compare", help="compare two certificates' extension values byte for byte"
    )
    p_compare.add_argument("cert_a", help="first certificate file")
    p_compare.add_argument("cert_b", help="second certificate file")
    p_compare.add_argument("--password-a", default=None, help="first PFX/P12 password")
    p_compare.add_argument("--password-b", default=None, help="second PFX/P12 password")
    p_compare.set_defaults(func=_cmd_compare)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (DerError, ValueError) as exc:
        print(f"sidext: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
