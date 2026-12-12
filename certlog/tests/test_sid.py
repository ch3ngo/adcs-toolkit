from __future__ import annotations

import pytest

from certlog.sid import (
    SidError,
    decode_sid,
    der_octet_string,
    encode_sid,
    is_sid_text,
    parse_sid_url,
    try_decode_sid,
    unwrap_octet_string,
)

ALICE = "S-1-5-21-1111111111-2222222222-3333333333-1105"
LOCAL_ADMINS = "S-1-5-32-544"


def test_encode_decode_roundtrip() -> None:
    # Well known SID with a fixed binary form.
    assert encode_sid(LOCAL_ADMINS) == bytes.fromhex("01020000000000052000000020020000")
    assert decode_sid(encode_sid(ALICE)) == ALICE


def test_small_sid_roundtrip() -> None:
    raw = encode_sid(LOCAL_ADMINS)
    assert len(raw) == 8 + 2 * 4
    assert decode_sid(raw) == LOCAL_ADMINS


def test_rejects_bad_sids() -> None:
    with pytest.raises(SidError):
        encode_sid("not-a-sid")
    with pytest.raises(SidError):
        decode_sid(b"\x01")
    with pytest.raises(SidError):
        decode_sid(b"\x01\x10" + b"\x00" * 6)


def test_try_decode_never_raises() -> None:
    assert try_decode_sid(b"") is None
    assert try_decode_sid(b"\x01\x02garbage") is None


def test_sid_url_form() -> None:
    url = f"tag:microsoft.com,2022-09-14:sid:{ALICE}"
    assert parse_sid_url(url) == ALICE
    assert parse_sid_url(url.upper()) == ALICE
    assert parse_sid_url("https://example.test/") is None
    assert parse_sid_url("tag:microsoft.com,2022-09-14:sid:nope") is None


def test_octet_string_wrapping() -> None:
    payload = encode_sid(ALICE)
    wrapped = der_octet_string(payload)
    assert wrapped[0] == 0x04
    assert unwrap_octet_string(wrapped) == payload
    assert unwrap_octet_string(payload) is None
    long_payload = b"\x41" * 300
    assert unwrap_octet_string(der_octet_string(long_payload)) == long_payload


def test_sid_text_detection() -> None:
    assert is_sid_text(ALICE)
    assert not is_sid_text("S-1")
