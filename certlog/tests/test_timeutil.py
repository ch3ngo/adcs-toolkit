"""Timestamp regression tests, including the go-ese FILETIME bug."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from certlog.timeutil import (
    FILETIME_EPOCH,
    datetime_to_filetime,
    filetime_to_datetime,
    iso_utc,
    parse_datetime_string,
    to_datetime,
)

# 2024-01-01 00:00:00 UTC, the reference value used by every FILETIME table.
KNOWN_2024_FILETIME = 133_485_408_000_000_000


def test_known_filetime_is_2024_not_1601() -> None:
    value = filetime_to_datetime(KNOWN_2024_FILETIME)
    assert value == datetime(2024, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    assert value.year == 2024
    # The go-ese bug rendered this value as 1601 or as a year past 16000.
    assert value.year != 1601
    assert value.year < 9000
    assert iso_utc(value) == "2024-01-01T00:00:00Z"


def test_filetime_epoch_is_1601() -> None:
    assert filetime_to_datetime(0) == FILETIME_EPOCH
    assert iso_utc(FILETIME_EPOCH) == "1601-01-01T00:00:00Z"


def test_hundred_nanosecond_precision() -> None:
    value = filetime_to_datetime(KNOWN_2024_FILETIME + 12_345_670)
    assert value == datetime(2024, 1, 1, 0, 0, 1, 234_567, tzinfo=timezone.utc)


def test_roundtrip() -> None:
    moment = datetime(2026, 11, 30, 23, 59, 59, 123_456, tzinfo=timezone.utc)
    ticks = datetime_to_filetime(moment)
    assert filetime_to_datetime(ticks) == moment


def test_naive_datetime_is_treated_as_utc() -> None:
    assert datetime_to_filetime(datetime(2024, 1, 1)) == KNOWN_2024_FILETIME
    assert to_datetime(datetime(2024, 1, 1)) == datetime(2024, 1, 1, tzinfo=timezone.utc)


def test_eight_byte_little_endian_input() -> None:
    raw = KNOWN_2024_FILETIME.to_bytes(8, "little")
    assert to_datetime(raw) == datetime(2024, 1, 1, tzinfo=timezone.utc)


def test_timezone_aware_input_is_converted_to_utc() -> None:
    moment = datetime(2024, 1, 1, 1, 0, 0, tzinfo=timezone(timedelta(hours=1)))
    assert to_datetime(moment) == datetime(2024, 1, 1, 0, 0, 0, tzinfo=timezone.utc)


def test_string_inputs() -> None:
    expected = datetime(2024, 1, 1, tzinfo=timezone.utc)
    assert parse_datetime_string("2024-01-01T00:00:00Z") == expected
    assert parse_datetime_string("2024-01-01T00:00:00+00:00") == expected
    assert parse_datetime_string("01/01/2024 00:00:00") == expected
    assert to_datetime("2024-01-01T00:00:00Z") == expected


def test_none_passes_through() -> None:
    assert to_datetime(None) is None


def test_out_of_range_and_bad_types() -> None:
    with pytest.raises(ValueError):
        filetime_to_datetime(-1)
    with pytest.raises(ValueError):
        filetime_to_datetime(2**63)
    with pytest.raises(TypeError):
        filetime_to_datetime("133485408000000000")
    with pytest.raises(ValueError):
        to_datetime(b"\x00\x01\x02")
    with pytest.raises(ValueError):
        parse_datetime_string("not a date")
