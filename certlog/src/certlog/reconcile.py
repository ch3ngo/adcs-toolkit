"""Joining the CA database against the CA and DC event logs."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterable

from .events import AuthEvent, CaEvent
from .model import RequestRecord, serial_keys

# CT_FLAG_DONOTPERSISTINDB is bit 0x1000 of the certificate template `flags`
# attribute (MS-CRTD 2.4, msPKI-Certificate-Template.flags), not of
# msPKI-Enrollment-Flag (MS-CRTD 2.26). Keep 0x1000 as the default and allow
# --donotpersist-flag 0x400 for documentation that quotes the older value.
DONOTPERSIST_FLAG = 0x1000

CODE_ORDER = (
    "AUTH_CERT_NEVER_ISSUED",
    "AUTH_CERT_ISSUED_BUT_NOT_PERSISTED",
    "ISSUED_NOT_IN_DATABASE",
)


@dataclass
class ReconcileFinding:
    code: str
    severity: str
    detail: str
    serial: str | None = None
    request_id: int | None = None
    requester: str = ""
    event_time: datetime | None = None
    template: str | None = None
    donotpersist: bool = False
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "detail": self.detail,
            "serial": self.serial,
            "request_id": self.request_id,
            "requester": self.requester,
            "event_time": self.event_time.isoformat() if self.event_time else None,
            "template": self.template,
            "donotpersist": self.donotpersist,
            "evidence": self.evidence,
        }

    def line(self) -> str:
        parts = [f"[{self.severity}] {self.code}"]
        if self.request_id is not None:
            parts.append(f"request {self.request_id}")
        if self.serial:
            parts.append(f"serial {self.serial}")
        if self.requester:
            parts.append(f"user {self.requester!r}")
        return " ".join(parts) + f": {self.detail}"


@dataclass
class ReconcileStats:
    requests: int = 0
    certificates: int = 0
    ca_events: int = 0
    ca_events_matched: int = 0
    auth_events: int = 0
    auth_events_matched: int = 0
    unverifiable: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "requests": self.requests,
            "certificates": self.certificates,
            "ca_events": self.ca_events,
            "ca_events_matched": self.ca_events_matched,
            "auth_events": self.auth_events,
            "auth_events_matched": self.auth_events_matched,
            "unverifiable": self.unverifiable,
        }


def _thumbprint(value: str | None) -> str:
    return "".join(ch for ch in (value or "").upper() if ch in "0123456789ABCDEF")


def _template_key(name: str | None) -> str:
    if not name:
        return ""
    return "".join(ch for ch in name.lower() if ch.isalnum())


def _display_serial(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex().upper()
    return str(value).strip().upper() or None


def reconcile(
    records: Iterable[RequestRecord],
    ca_events: Iterable[CaEvent],
    auth_events: Iterable[AuthEvent],
    *,
    template_flags: dict[str, int] | None = None,
    donotpersist_flag: int = DONOTPERSIST_FLAG,
) -> tuple[list[ReconcileFinding], ReconcileStats]:
    """Compare issued serials against the CA log and the DC logon events."""
    records = list(records)
    ca_events = list(ca_events)
    auth_events = list(auth_events)
    template_flags = template_flags or {}

    stats = ReconcileStats(
        requests=len(records),
        certificates=sum(1 for record in records if record.cert is not None),
        ca_events=len(ca_events),
        auth_events=len(auth_events),
    )

    db_serials: set[str] = set()
    db_request_ids: set[int] = set()
    db_thumbprints: set[str] = set()
    for record in records:
        db_serials.update(record.serial_keys)
        if record.request_id is not None:
            db_request_ids.add(record.request_id)
        if record.cert is not None and record.cert.thumbprint_sha1:
            db_thumbprints.add(_thumbprint(record.cert.thumbprint_sha1))

    ca_serials: set[str] = set()
    for event in ca_events:
        ca_serials.update(serial_keys(event.serial_raw))

    findings: list[ReconcileFinding] = []
    seen: set[tuple[Any, ...]] = set()

    # 4886/4887: an issuance the DB does not know about (H2 / DONOTPERSIST).
    for event in ca_events:
        serials = serial_keys(event.serial_raw)
        matched = bool(serials & db_serials)
        if not matched and event.request_id is not None and event.request_id in db_request_ids:
            matched = True
        if matched:
            stats.ca_events_matched += 1
            continue
        if not serials and event.request_id is None:
            stats.unverifiable += 1
            continue

        template = event.template
        flags = template_flags.get(_template_key(template)) if template else None
        donotpersist = bool(flags is not None and flags & donotpersist_flag)
        reason = "the CA log records the issuance but the database has no row"
        if donotpersist:
            reason += (
                f"; template {template!r} carries DONOTPERSISTINDB "
                f"(0x{flags:X}), so this is expected H2 behaviour"
            )
        else:
            reason += "; H2 candidate (row deleted, or a DONOTPERSIST template)"

        key = ("ISSUED_NOT_IN_DATABASE", _display_serial(event.serial_raw), event.request_id)
        if key in seen:
            continue
        seen.add(key)
        findings.append(
            ReconcileFinding(
                code="ISSUED_NOT_IN_DATABASE",
                severity="HIGH",
                detail=reason,
                serial=_display_serial(event.serial_raw),
                request_id=event.request_id,
                requester=event.requester,
                event_time=event.time,
                template=template,
                donotpersist=donotpersist,
                evidence={
                    "attributes": event.attributes.as_dict(),
                    "template_flags": f"0x{flags:X}" if flags is not None else None,
                },
            )
        )

    # 4768: an authentication with a certificate the CA never issued (golden
    # certificate, forged certificate, ESC12) or issued but did not persist.
    for event in auth_events:
        serials = serial_keys(event.serial_raw)
        thumbprint = _thumbprint(event.thumbprint)

        matched_db = bool(serials & db_serials) or bool(thumbprint and thumbprint in db_thumbprints)
        if matched_db:
            stats.auth_events_matched += 1
            continue
        if not serials and not thumbprint:
            stats.unverifiable += 1
            continue

        issued_per_log = bool(serials & ca_serials)
        if issued_per_log:
            code = "AUTH_CERT_ISSUED_BUT_NOT_PERSISTED"
            severity = "MEDIUM"
            detail = (
                "the certificate serial appears in the CA log but not in the database; "
                "the logon used an issued certificate that was never persisted"
            )
        else:
            code = "AUTH_CERT_NEVER_ISSUED"
            severity = "CRITICAL"
            detail = (
                "authenticated with a certificate never issued by this CA: the serial is "
                "absent from both the CA database and the 4886/4887 log (golden or forged "
                "certificate, ESC12 shape)"
            )

        key = (code, _display_serial(event.serial_raw), thumbprint)
        if key in seen:
            continue
        seen.add(key)
        findings.append(
            ReconcileFinding(
                code=code,
                severity=severity,
                detail=detail,
                serial=_display_serial(event.serial_raw),
                request_id=None,
                requester=event.target_user,
                event_time=event.time,
                template=None,
                evidence={
                    "issuer": event.issuer,
                    "thumbprint": event.thumbprint,
                },
            )
        )

    findings.sort(
        key=lambda item: (
            CODE_ORDER.index(item.code) if item.code in CODE_ORDER else len(CODE_ORDER),
            item.event_time or datetime.min,
            item.serial or "",
        )
    )
    return findings, stats


def render_text(findings: list[ReconcileFinding], stats: ReconcileStats) -> str:
    lines = [
        "certlog reconcile",
        (
            f"database requests: {stats.requests} (with certificate: {stats.certificates}), "
            f"CA events: {stats.ca_events} (matched: {stats.ca_events_matched}), "
            f"4768 events: {stats.auth_events} (matched: {stats.auth_events_matched})"
        ),
        "",
    ]
    for finding in findings:
        lines.append(finding.line())
        if finding.template:
            lines.append(f"  template: {finding.template}")
        if finding.event_time:
            lines.append(f"  event time: {finding.event_time.isoformat()}")
        lines.append("")
    if findings:
        lines.append(f"{len(findings)} findings")
    else:
        lines.append("0 findings")
    if stats.unverifiable:
        lines.append(f"{stats.unverifiable} event rows had neither a serial nor a thumbprint")
    return "\n".join(lines).rstrip() + "\n"
