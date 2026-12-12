"""X.509 parsing for certificates issued by the CA.

Everything here is defensive: a malformed or unusual extension must never
abort a database dump, it produces a partial ``CertInfo`` and a warning.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterable

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtensionOID, ObjectIdentifier

from .sid import parse_sid_url, try_decode_sid, unwrap_octet_string
from .timeutil import UTC

SID_EXTENSION_OID = "1.3.6.1.4.1.311.25.2"
UPN_OTHERNAME_OID = "1.3.6.1.4.1.311.20.2.3"

EKU_NAMES: dict[str, str] = {
    "1.3.6.1.5.5.7.3.1": "serverAuth",
    "1.3.6.1.5.5.7.3.2": "clientAuth",
    "1.3.6.1.5.5.7.3.3": "codeSigning",
    "1.3.6.1.5.5.7.3.4": "emailProtection",
    "1.3.6.1.5.5.7.3.5": "ipsecEndSystem",
    "1.3.6.1.5.5.7.3.6": "ipsecTunnel",
    "1.3.6.1.5.5.7.3.7": "ipsecUser",
    "1.3.6.1.5.5.7.3.8": "timeStamping",
    "1.3.6.1.5.5.7.3.9": "OCSPSigning",
    "1.3.6.1.4.1.311.10.3.4": "microsoftEncryptedFileSystem",
    "1.3.6.1.4.1.311.20.2.2": "microsoftSmartcardLogon",
    "1.3.6.1.4.1.311.10.3.12": "microsoftDocumentSigning",
    "2.5.29.37.0": "anyExtendedKeyUsage",
}

_MAX_TEXT_LENGTH = 512


def _clip(value: str) -> str:
    return value if len(value) <= _MAX_TEXT_LENGTH else value[:_MAX_TEXT_LENGTH] + "..."


def _decode_der_text(raw: bytes) -> str | None:
    """Decode the DER string types used inside an otherName value."""
    if not raw:
        return None
    tag = raw[0]
    if tag not in (0x0C, 0x13, 0x16, 0x1E):
        return None
    if len(raw) < 2:
        return None
    length_byte = raw[1]
    if length_byte < 0x80:
        length, offset = length_byte, 2
    else:
        count = length_byte & 0x7F
        if count == 0 or count > 4 or len(raw) < 2 + count:
            return None
        length = int.from_bytes(raw[2 : 2 + count], "big")
        offset = 2 + count
    payload = raw[offset : offset + length]
    if len(payload) < length:
        return None
    try:
        if tag == 0x1E:
            return payload.decode("utf-16-be")
        return payload.decode("utf-8" if tag == 0x0C else "ascii")
    except UnicodeDecodeError:
        return payload.decode("latin-1", "replace")


def decode_extension_sid(raw: bytes) -> str | None:
    """Decode the value of extension ``1.3.6.1.4.1.311.25.2``.

    Windows wraps the binary SID in a DER OCTET STRING, but a few
    implementations emit the SID bytes directly, so both are accepted.
    """
    if not raw:
        return None
    inner = unwrap_octet_string(raw)
    if inner is not None:
        sid = try_decode_sid(inner)
        if sid:
            return sid
        # Some CAs double wrap the OCTET STRING.
        deeper = unwrap_octet_string(inner)
        if deeper is not None:
            sid = try_decode_sid(deeper)
            if sid:
                return sid
    return try_decode_sid(raw)


@dataclass
class SanEntry:
    form: str
    value: str
    sid: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"form": self.form, "value": self.value}
        if self.sid:
            payload["sid"] = self.sid
        return payload


@dataclass
class CertInfo:
    der: bytes
    subject: str
    issuer: str
    serial_hex: str
    serial_int: int
    not_before: datetime | None
    not_after: datetime | None
    sans: list[SanEntry] = field(default_factory=list)
    sid: str | None = None
    sid_present: bool = False
    eku_oids: list[str] = field(default_factory=list)
    eku_names: list[str] = field(default_factory=list)
    policies: list[str] = field(default_factory=list)
    is_ca: bool = False
    basic_constraints_present: bool = False
    path_length: int | None = None
    cdp: list[str] = field(default_factory=list)
    aia: list[str] = field(default_factory=list)
    fingerprint_sha256: str = ""
    thumbprint_sha1: str = ""
    warnings: list[str] = field(default_factory=list)

    @property
    def san_values(self) -> list[str]:
        return [entry.value for entry in self.sans]

    @property
    def upn_sans(self) -> list[str]:
        return [e.value for e in self.sans if e.form == "upn"]

    @property
    def dns_sans(self) -> list[str]:
        return [e.value for e in self.sans if e.form == "dns"]

    @property
    def sid_url_sans(self) -> list[str]:
        return [e.value for e in self.sans if e.form == "uri" and e.sid]

    def to_dict(self, include_der: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "subject": self.subject,
            "issuer": self.issuer,
            "serial": self.serial_hex,
            "not_before": _iso(self.not_before),
            "not_after": _iso(self.not_after),
            "san": [entry.to_dict() for entry in self.sans],
            "sid": self.sid,
            "sid_present": self.sid_present,
            "eku": self.eku_oids,
            "eku_names": self.eku_names,
            "certificate_policies": self.policies,
            "is_ca": self.is_ca,
            "basic_constraints_present": self.basic_constraints_present,
            "path_length": self.path_length,
            "cdp": self.cdp,
            "aia": self.aia,
            "sha256": self.fingerprint_sha256,
            "thumbprint_sha1": self.thumbprint_sha1,
        }
        if self.warnings:
            payload["warnings"] = list(self.warnings)
        if include_der:
            import base64

            payload["der_base64"] = base64.b64encode(self.der).decode("ascii")
        return payload


def _iso(value: datetime | None) -> str | None:
    from .timeutil import iso_utc

    return iso_utc(value)


def _collect_general_names(names: Iterable[Any], warnings: list[str]) -> list[SanEntry]:
    entries: list[SanEntry] = []
    for name in names:
        if isinstance(name, x509.DNSName):
            entries.append(SanEntry("dns", name.value))
        elif isinstance(name, x509.RFC822Name):
            entries.append(SanEntry("email", name.value))
        elif isinstance(name, x509.UniformResourceIdentifier):
            entries.append(SanEntry("uri", name.value, sid=parse_sid_url(name.value)))
        elif isinstance(name, x509.IPAddress):
            entries.append(SanEntry("ip", str(name.value)))
        elif isinstance(name, x509.DirectoryName):
            try:
                value = name.value.rfc4514_string()
            except Exception:  # pragma: no cover - exotic names
                value = repr(name.value)
            entries.append(SanEntry("dirname", value))
        elif isinstance(name, x509.RegisteredID):
            entries.append(SanEntry("registered_id", name.value.dotted_string))
        elif isinstance(name, x509.OtherName):
            oid = name.type_id.dotted_string
            decoded = _decode_der_text(bytes(name.value))
            form = "upn" if oid == UPN_OTHERNAME_OID else "othername"
            entries.append(
                SanEntry(form, decoded if decoded is not None else bytes(name.value).hex(), sid=None)
            )
            if decoded is None:
                warnings.append(f"undecodable otherName {oid}")
        else:  # pragma: no cover - future cryptography name types
            warnings.append(f"unsupported GeneralName {type(name).__name__}")
    return entries


def parse_certificate(der: bytes | bytearray | memoryview) -> CertInfo:
    """Parse a DER certificate into :class:`CertInfo`.

    Raises:
        ValueError: the bytes are not a parseable X.509 certificate.
    """
    raw = bytes(der)
    try:
        cert = x509.load_der_x509_certificate(raw)
    except Exception as exc:
        raise ValueError(f"not a DER X.509 certificate: {exc}") from exc

    warnings: list[str] = []
    sid_present = False
    sid: str | None = None

    try:
        extension = cert.extensions.get_extension_for_oid(ObjectIdentifier(SID_EXTENSION_OID))
        sid_present = True
        sid = decode_extension_sid(extension.value.value)  # type: ignore[union-attr]
        if sid is None:
            warnings.append("SID extension present but not decodable")
    except x509.ExtensionNotFound:
        pass
    except Exception as exc:  # pragma: no cover - defensive
        warnings.append(f"SID extension read failed: {exc}")

    sans: list[SanEntry] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = _collect_general_names(san_ext.value, warnings)
    except x509.ExtensionNotFound:
        pass
    except Exception as exc:  # pragma: no cover - defensive
        warnings.append(f"SAN read failed: {exc}")

    eku_oids: list[str] = []
    try:
        eku_ext = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        eku_oids = [oid.dotted_string for oid in eku_ext.value]
    except x509.ExtensionNotFound:
        pass
    except Exception as exc:  # pragma: no cover - defensive
        warnings.append(f"EKU read failed: {exc}")

    policies: list[str] = []
    try:
        policy_ext = cert.extensions.get_extension_for_class(x509.CertificatePolicies)
        policies = [info.policy_identifier.dotted_string for info in policy_ext.value]
    except x509.ExtensionNotFound:
        pass
    except Exception as exc:  # pragma: no cover - defensive
        warnings.append(f"policy read failed: {exc}")

    is_ca = False
    bc_present = False
    path_length: int | None = None
    try:
        bc_ext = cert.extensions.get_extension_for_class(x509.BasicConstraints)
        bc_present = True
        is_ca = bool(bc_ext.value.ca)
        path_length = bc_ext.value.path_length
    except x509.ExtensionNotFound:
        pass
    except Exception as exc:  # pragma: no cover - defensive
        warnings.append(f"basic constraints read failed: {exc}")

    cdp: list[str] = []
    try:
        cdp_ext = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints)
        for point in cdp_ext.value:
            for name in point.full_name or ():
                if isinstance(name, x509.UniformResourceIdentifier) and name.value not in cdp:
                    cdp.append(name.value)
            if point.relative_name is not None:
                rendered = "relative:" + point.relative_name.rfc4514_string()
                if rendered not in cdp:
                    cdp.append(rendered)
    except x509.ExtensionNotFound:
        pass
    except Exception as exc:  # pragma: no cover - defensive
        warnings.append(f"CDP read failed: {exc}")

    aia: list[str] = []
    try:
        aia_ext = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess)
        for description in aia_ext.value:
            location = description.access_location
            if isinstance(location, x509.UniformResourceIdentifier):
                if location.value not in aia:
                    aia.append(location.value)
    except x509.ExtensionNotFound:
        pass
    except Exception as exc:  # pragma: no cover - defensive
        warnings.append(f"AIA read failed: {exc}")

    # cryptography returns naive datetimes for the validity period; X.509 times
    # are UTC, so make that explicit rather than letting the host time zone in.
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc

    return CertInfo(
        der=raw,
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        serial_hex=format(cert.serial_number, "X"),
        serial_int=cert.serial_number,
        not_before=not_before,
        not_after=not_after,
        sans=sans,
        sid=sid,
        sid_present=sid_present,
        eku_oids=eku_oids,
        eku_names=[EKU_NAMES.get(oid, oid) for oid in eku_oids],
        policies=policies,
        is_ca=is_ca,
        basic_constraints_present=bc_present,
        path_length=path_length,
        cdp=cdp,
        aia=aia,
        fingerprint_sha256=cert.fingerprint(hashes.SHA256()).hex().upper(),
        thumbprint_sha1=cert.fingerprint(hashes.SHA1()).hex().upper(),
        warnings=warnings,
    )
