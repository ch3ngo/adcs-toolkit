"""Rogue CEP/CES: canned NTLM exchange, hashcat capture, Basic capture, CLI."""

from __future__ import annotations

import base64
import datetime
import http.client
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from impacket.ntlm import NTLMAuthChallenge

from cesmap import xcep
from cesmap.cli import main as cli_main
from cesmap.rogue import RogueServer, build_type2

from conftest import build_type3


@pytest.fixture
def rogue(tmp_path):
    server = RogueServer("127.0.0.1", 0, output_dir=str(tmp_path), use_tls=False)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def post(port: int, path: str, body: bytes = b"", headers: dict | None = None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    connection.request("POST", path, body=body, headers=headers or {})
    response = connection.getresponse()
    data = response.read()
    headers_out: dict[str, str] = {}
    for key, value in response.getheaders():
        # duplicate headers (WWW-Authenticate: NTLM + Basic) are joined, not
        # collapsed, so the challenge assertions can see every scheme
        headers_out[key] = f"{headers_out[key]}, {value}" if key in headers_out else value
    result = (response.status, headers_out, data)
    connection.close()
    return result


def test_type2_message_is_parseable():
    challenge = b"\x01" * 8
    message = build_type2(challenge, domain="LAB", computer="ROGUE")
    parsed = NTLMAuthChallenge(message)
    assert parsed["challenge"] == challenge
    assert parsed["message_type"] == 2


def test_get_returns_landing_page(rogue):
    connection = http.client.HTTPConnection("127.0.0.1", rogue.server_address[1], timeout=5)
    connection.request("GET", "/")
    response = connection.getresponse()
    assert response.status == 200
    assert b"rogue" in response.read()
    connection.close()


def test_anonymous_post_is_challenged(rogue):
    status, headers, _ = post(rogue.server_address[1], "/ADPolicyProvider_CEP_UsernamePassword/service.svc/CEP", b"<GetPolicies/>")
    assert status == 401
    assert "NTLM" in headers.get("WWW-Authenticate", "")


def test_ntlm_exchange_captures_hashcat_line(rogue, ntlm_exchange):
    port = rogue.server_address[1]
    path = "/LAB-CA01-CA_CES_UsernamePassword/service.svc/CES"

    status, headers, _ = post(port, path, b"<RequestSecurityToken/>")
    assert status == 401

    type1 = base64.b64encode(ntlm_exchange["type1"]).decode()
    status, headers, _ = post(port, path, b"<RequestSecurityToken/>", {"Authorization": "NTLM " + type1})
    assert status == 401
    token = headers["WWW-Authenticate"].split(" ", 1)[1]
    challenge = NTLMAuthChallenge(base64.b64decode(token))
    assert challenge["challenge"] == rogue.challenge

    type3 = build_type3("alice", "LAB", "P@ssw0rd", rogue.challenge)
    status, _, body = post(port, path, b"<RequestSecurityToken/>", {"Authorization": "NTLM " + base64.b64encode(type3).decode()})
    assert status == 500

    captured = [item for item in rogue.captures if item.get("kind") == "ntlm"]
    assert len(captured) == 1
    record = captured[0]
    assert record["user"] == "alice"
    assert record["domain"] == "LAB"
    line = record["hash"]
    assert line.startswith("alice::LAB:")
    assert line.count(":") == 5
    assert record["challenge"] == rogue.challenge.hex()

    with open(rogue.output_dir + "/ntlm-hashes.txt", encoding="utf-8") as handle:
        assert handle.read().strip() == line


def test_basic_post_captures_credentials(rogue):
    port = rogue.server_address[1]
    token = base64.b64encode(b"lab\\bob:P@ssw0rd").decode()
    status, _, body = post(
        port,
        "/ADPolicyProvider_CEP_UsernamePassword/service.svc/CEP",
        b"<GetPolicies/>",
        {"Authorization": "Basic " + token},
    )
    assert status == 200
    policy = xcep.parse_get_policies_response(body)
    assert policy.friendly_name == rogue.policy_name
    assert rogue.advertised_ces_url in [uri.uri for uri in policy.all_uris()]
    assert len(policy.templates) == 3
    assert policy.template_by_name("Machine").enroll is True

    captured = [item for item in rogue.captures if item.get("kind") == "basic"]
    assert captured[0]["user"] == "lab\\bob"
    assert captured[0]["password"] == "P@ssw0rd"
    with open(rogue.output_dir + "/basic-creds.txt", encoding="utf-8") as handle:
        assert "lab\\bob:P@ssw0rd" in handle.read()


def test_ntlm_policy_post_returns_policy(rogue, ntlm_exchange):
    port = rogue.server_address[1]
    path = "/ADPolicyProvider_CEP_UsernamePassword/service.svc/CEP"
    type1 = base64.b64encode(ntlm_exchange["type1"]).decode()
    status, headers, _ = post(port, path, b"<GetPolicies/>", {"Authorization": "NTLM " + type1})
    assert status == 401
    type3 = build_type3("SRV01$", "LAB", "machine-pass", rogue.challenge)
    status, _, body = post(port, path, b"<GetPolicies/>", {"Authorization": "NTLM " + base64.b64encode(type3).decode()})
    assert status == 200
    policy = xcep.parse_get_policies_response(body)
    assert policy.policy_id is not None
    assert policy.cas[0].enroll_permission is True


def test_cli_policy_anonymous_then_basic(rogue, capsys):
    url = "http://127.0.0.1:%d/ADPolicyProvider_CEP_UsernamePassword/service.svc/CEP" % rogue.server_address[1]
    assert cli_main(["policy", "--url", url]) == 3
    output = capsys.readouterr().out
    assert "HTTP 401" in output
    assert "NTLM" in output

    assert cli_main(["policy", "--url", url, "--auth", "basic", "-u", "alice", "-p", "P@ssw0rd"]) == 0
    output = capsys.readouterr().out
    assert "Contoso" not in output
    assert "Machine" in output
    assert "UsernamePassword" in output


def test_cli_enroll_reports_ca_denial(rogue, tmp_path, capsys):
    url = "http://127.0.0.1:%d/LAB-CA01-CA_CES_UsernamePassword/service.svc/CES" % rogue.server_address[1]
    code = cli_main(
        [
            "enroll",
            "--url",
            url,
            "--template",
            "Machine",
            "--generate",
            "--auth",
            "basic",
            "-u",
            "alice",
            "-p",
            "P@ssw0rd",
            "--out",
            str(tmp_path / "cert.pfx"),
        ]
    )
    assert code == 1
    output = capsys.readouterr().out
    assert "state=denied" in output
    assert "CERTSRV_E_ENROLL_DENIED" in output
    assert not (tmp_path / "cert.pfx").exists()


def _self_signed(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rogue.lab.local")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "rogue.pem"
    key_path = tmp_path / "rogue.key"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return str(cert_path), str(key_path)


def test_tls_mode(tmp_path):
    cert_path, key_path = _self_signed(tmp_path)
    server = RogueServer(
        "127.0.0.1",
        0,
        certfile=cert_path,
        keyfile=key_path,
        output_dir=str(tmp_path / "loot"),
        use_tls=True,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        connection = http.client.HTTPSConnection("127.0.0.1", server.server_address[1], timeout=5, context=context)
        connection.request("POST", "/CEP", body=b"<GetPolicies/>")
        response = connection.getresponse()
        assert response.status == 401
        assert server.advertised_ces_url.startswith("https://127.0.0.1:")
        connection.close()
    finally:
        server.shutdown()
        server.server_close()
