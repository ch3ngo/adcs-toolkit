"""Reading the exported event CSVs.

Two files are expected, both produced by ``scripts/Export-AdcsEvents.ps1``:

``ca-events.csv`` (4886/4887)
    EventID,TimeCreated,RequestID,Requester,Attributes,SerialNumber

``auth-4768.csv`` (4768 on the DC)
    EventID,TimeCreated,TargetUserName,CertIssuerName,CertSerialNumber,CertThumbprint

Headers are matched case and punctuation insensitively, so ``RequestId`` or
``Request ID`` also work. Extra columns are ignored.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from .attributes import RequestAttributes
from .timeutil import parse_datetime_string


class EventError(RuntimeError):
    """An event CSV is missing a required column or is unreadable."""


def _key(name: str) -> str:
    return "".join(ch for ch in (name or "").strip().lower() if ch.isalnum())


def _normalise_row(row: dict[str, Any]) -> dict[str, Any]:
    return {_key(key): value for key, value in row.items() if key is not None}


def _pick(row: dict[str, Any], *names: str) -> str | None:
    for name in names:
        value = row.get(_key(name))
        if value is not None:
            return str(value)
    return None


def _to_int(value: str | None) -> int | None:
    if value is None:
        return None
    text = value.strip()
    if not text:
        return None
    try:
        return int(text, 0)
    except ValueError:
        try:
            return int(text, 10)
        except ValueError:
            return None


def _to_time(value: str | None) -> datetime | None:
    if value is None or not value.strip():
        return None
    try:
        return parse_datetime_string(value)
    except ValueError:
        return None


@dataclass
class CaEvent:
    event_id: int | None
    time: datetime | None
    request_id: int | None
    requester: str
    attributes: RequestAttributes
    serial_raw: str | None
    row: dict[str, Any] = field(default_factory=dict)

    @property
    def template(self) -> str | None:
        return self.attributes.template

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "time": self.time.isoformat() if self.time else None,
            "request_id": self.request_id,
            "requester": self.requester,
            "template": self.template,
            "serial": self.serial_raw,
            "attributes": self.attributes.as_dict(),
        }


@dataclass
class AuthEvent:
    event_id: int | None
    time: datetime | None
    target_user: str
    issuer: str
    serial_raw: str | None
    thumbprint: str | None
    row: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "time": self.time.isoformat() if self.time else None,
            "target_user": self.target_user,
            "issuer": self.issuer,
            "serial": self.serial_raw,
            "thumbprint": self.thumbprint,
        }


def _open_rows(path: str | Path) -> tuple[list[str], list[dict[str, Any]]]:
    source = Path(path)
    if not source.is_file():
        raise EventError(f"event file not found: {source}")
    try:
        with source.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None:
                raise EventError(f"event file has no header: {source}")
            headers = [name for name in reader.fieldnames if name]
            rows = [_normalise_row(row) for row in reader]
    except OSError as exc:
        raise EventError(f"cannot read {source}: {exc}") from exc
    return headers, rows


def read_ca_events(path: str | Path) -> list[CaEvent]:
    """Load 4886/4887 rows exported from the CA security log."""
    headers, rows = _open_rows(path)
    keys = {_key(header) for header in headers}
    if not keys.intersection({"requestid", "request", "requestnumber"}):
        raise EventError(
            f"{path} has no RequestID column; headers seen: {sorted(headers)}"
        )

    events: list[CaEvent] = []
    for row in rows:
        if not any(value not in (None, "") for value in row.values()):
            continue
        attributes = RequestAttributes.from_string(_pick(row, "Attributes", "RequestAttributes"))
        events.append(
            CaEvent(
                event_id=_to_int(_pick(row, "EventID", "EventId", "Id")),
                time=_to_time(_pick(row, "TimeCreated", "Time", "Timestamp")),
                request_id=_to_int(_pick(row, "RequestID", "RequestId", "Request Number")),
                requester=_pick(row, "Requester", "RequesterName", "SubjectUserName") or "",
                attributes=attributes,
                serial_raw=_pick(row, "SerialNumber", "Serial", "CertificateSerialNumber"),
                row=row,
            )
        )
    return events


def read_auth_events(path: str | Path) -> list[AuthEvent]:
    """Load 4768 rows exported from a domain controller security log."""
    headers, rows = _open_rows(path)
    keys = {_key(header) for header in headers}
    if "certserialnumber" not in keys and "serial" not in keys and "serialnumber" not in keys:
        raise EventError(
            f"{path} has no certificate serial column; headers seen: {sorted(headers)}"
        )

    events: list[AuthEvent] = []
    for row in rows:
        if not any(value not in (None, "") for value in row.values()):
            continue
        events.append(
            AuthEvent(
                event_id=_to_int(_pick(row, "EventID", "EventId", "Id")),
                time=_to_time(_pick(row, "TimeCreated", "Time", "Timestamp")),
                target_user=_pick(row, "TargetUserName", "TargetUser", "AccountName") or "",
                issuer=_pick(row, "CertIssuerName", "IssuerName", "CertificationAuthority") or "",
                serial_raw=_pick(
                    row, "CertSerialNumber", "CertificateSerialNumber", "SerialNumber", "Serial"
                ),
                thumbprint=_pick(row, "CertThumbprint", "CertificateThumbprint", "Thumbprint"),
                row=row,
            )
        )
    return events


def normalise_template_flags(document: Any) -> dict[str, int]:
    """Accept ``{"User": 4096}`` or ``{"User": "0x1000"}`` and normalise keys."""
    flags: dict[str, int] = {}
    if not isinstance(document, dict):
        return flags
    for name, value in document.items():
        try:
            flags[_template_key(str(name))] = int(value, 0) if isinstance(value, str) else int(value)
        except (TypeError, ValueError):
            continue
    return flags


def _template_key(name: str) -> str:
    return "".join(ch for ch in name.strip().lower() if ch.isalnum())


def load_template_flags(path: str | Path) -> dict[str, int]:
    """Load a template -> enrollment flags map from JSON or CSV."""
    import json

    source = Path(path)
    if not source.is_file():
        raise EventError(f"template flags file not found: {source}")
    if source.suffix.lower() == ".json":
        try:
            document = json.loads(source.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise EventError(f"{source} is not valid JSON: {exc}") from exc
        # Allow either a flat map or {"templates": {...}}.
        if isinstance(document, dict) and "templates" in document:
            document = document["templates"]
        return normalise_template_flags(document)

    flags: dict[str, int] = {}
    _, rows = _open_rows(source)
    for row in rows:
        name = _pick(row, "Template", "TemplateName", "Name")
        value = _pick(row, "EnrollmentFlags", "Flags", "msPKI-Enrollment-Flag")
        if not name or value is None:
            continue
        parsed = _to_int(value)
        if parsed is not None:
            flags[_template_key(name)] = parsed
    return flags
