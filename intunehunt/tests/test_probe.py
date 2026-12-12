"""Probe and NTLM challenge decoding tests against a local stub."""

from __future__ import annotations

import socket
from pathlib import Path

from intunehunt.probe import decode_ntlm_challenge, probe

FIXTURES = Path(__file__).parent / "fixtures"


def test_canned_challenge_decodes(ntlm_challenge):
    decoded = decode_ntlm_challenge(ntlm_challenge)
    assert decoded is not None
    assert decoded["type"] == 2
    assert decoded["target_name"] == "LAB"
    assert decoded["domain"] == "LAB"
    assert decoded["host"] == "SRV01"
    assert decoded["dns_domain"] == "lab.local"
    assert decoded["dns_host"] == "SRV01.lab.local"
    assert decoded["flags"].startswith("0x")
    assert decoded["av_pairs"]["nb_computer_name"] == "SRV01"


def test_garbage_is_not_a_challenge():
    assert decode_ntlm_challenge("not base64 !!") is None
    assert decode_ntlm_challenge("") is None
    assert decode_ntlm_challenge("aGVsbG8gd29ybGQ=") is None


def test_probe_against_stub(stub_server):
    result = probe(stub_server, timeout=5)
    checks = {check["name"]: check for check in result["checks"]}

    admin = checks["mscep_admin"]
    assert admin["status"] == 401
    assert admin["auth_schemes"] == ["NEGOTIATE", "NTLM"]
    assert admin["ntlm"]["domain"] == "LAB"
    assert admin["ntlm"]["host"] == "SRV01"
    assert admin["ntlm"]["dns_domain"] == "lab.local"

    caps = checks["mscep_caps"]
    assert caps["status"] == 200
    assert "GetCACaps" in caps["body_prefix"]

    assert result["admin_anonymous"] is False
    assert result["ntlm_negotiated"] is True


def test_probe_reports_connection_errors_without_raising():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    result = probe(f"http://127.0.0.1:{port}", timeout=2)
    assert result["admin_anonymous"] is False
    assert result["ntlm_negotiated"] is False
    for check in result["checks"]:
        assert check["status"] is None
        assert check["error"]


def test_challenge_fixture_is_readable():
    value = (FIXTURES / "ntlm_challenge.txt").read_text(encoding="utf-8").strip()
    assert len(value) > 100


def test_ntlm_type1_is_a_negotiate_message():
    from intunehunt.probe import ntlm_type1

    message = ntlm_type1()
    assert message[:8] == b"NTLMSSP\x00"
    assert int.from_bytes(message[8:12], "little") == 1
    assert len(message) == 32
    # flags at 12..16, then empty domain and workstation fields
    assert int.from_bytes(message[12:16], "little") != 0
    # empty domain and workstation, offsets point past the 32-byte header
    assert message[16:20] == b"\x00" * 4
    assert int.from_bytes(message[20:24], "little") == 32
    assert message[24:28] == b"\x00" * 4
    assert int.from_bytes(message[28:32], "little") == 32
