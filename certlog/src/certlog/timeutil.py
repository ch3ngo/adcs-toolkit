"""Timestamp handling.

ESE (JET) datetime columns and the AD CS CA database store FILETIME: the
number of 100 nanosecond ticks since 1601-01-01 00:00:00 UTC. Some EDB
tooling has historically got this wrong (the go-ese timestamp bug turned a
2024 date into 1601 or into a year past 16000), so this module is the single
conversion point and carries an explicit regression test.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Final

UTC: Final = timezone.utc
FILETIME_EPOCH: Final = datetime(1601, 1, 1, tzinfo=UTC)
TICKS_PER_SECOND: Final = 10_000_000
TICKS_PER_MICROSECOND: Final = 10

# 9999-12-31 23:59:59.999999 in FILETIME ticks.
MAX_FILETIME: Final = 2_650_467_743_999_999_999


def filetime_to_datetime(value: int | float) -> datetime:
    """Convert a FILETIME tick count to a timezone-aware UTC datetime.

    Raises:
        ValueError: the value is outside the representable FILETIME range.
        TypeError: the value is not numeric.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"FILETIME must be numeric, got {type(value).__name__}")
    if value < 0:
        raise ValueError(f"negative FILETIME is not supported: {value!r}")

    ticks = int(value)
    if ticks > MAX_FILETIME:
        raise ValueError(f"FILETIME outside the representable range: {ticks}")

    seconds, remainder = divmod(ticks, TICKS_PER_SECOND)
    try:
        return FILETIME_EPOCH + timedelta(
            seconds=seconds, microseconds=remainder // TICKS_PER_MICROSECOND
        )
    except OverflowError as exc:  # pragma: no cover - guarded by MAX_FILETIME
        raise ValueError(f"FILETIME outside the representable range: {ticks}") from exc


def datetime_to_filetime(value: datetime) -> int:
    """Convert a datetime to FILETIME ticks, treating naive input as UTC."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    delta = value.astimezone(UTC) - FILETIME_EPOCH
    return (delta.days * 86_400 + delta.seconds) * TICKS_PER_SECOND + (
        delta.microseconds * TICKS_PER_MICROSECOND
    )


def to_datetime(value: Any) -> datetime | None:
    """Best-effort conversion of a database value to an aware UTC datetime.

    Accepted forms: ``None``, ``datetime`` (naive is treated as UTC), ``int``
    or ``float`` FILETIME, an 8 byte little-endian FILETIME, and an ISO 8601
    or ``DD/MM/YYYY HH:MM:SS`` string.
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    if isinstance(value, bool):
        raise TypeError("boolean is not a timestamp")
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        if len(raw) != 8:
            raise ValueError(f"expected an 8 byte FILETIME, got {len(raw)} bytes")
        return filetime_to_datetime(int.from_bytes(raw, "little"))
    if isinstance(value, (int, float)):
        return filetime_to_datetime(value)
    if isinstance(value, str):
        return parse_datetime_string(value)
    raise TypeError(f"unsupported timestamp type: {type(value).__name__}")


def parse_datetime_string(value: str) -> datetime:
    """Parse the timestamp formats produced by the exporters and by Python."""
    text = value.strip()
    if not text:
        raise ValueError("empty timestamp")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%Y-%m-%d %H:%M:%S"):
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            raise ValueError(f"unrecognised timestamp: {value!r}") from None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def iso_utc(value: datetime | None) -> str | None:
    """Render a datetime as a compact UTC ISO 8601 string."""
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    value = value.astimezone(UTC)
    if value.microsecond:
        return value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")
