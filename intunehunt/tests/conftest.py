"""Shared pytest fixtures: a local NDES stub with a canned NTLM challenge."""

from __future__ import annotations

import base64
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="session")
def ntlm_challenge() -> str:
    return (FIXTURES / "ntlm_challenge.txt").read_text(encoding="utf-8").strip()


class _StubHandler(BaseHTTPRequestHandler):
    challenge = ""

    def log_message(self, *args):  # keep pytest output clean
        pass

    def do_GET(self):  # noqa: N802
        if self.path.startswith("/certsrv/mscep/mscep.dll"):
            body = b"GetCACaps\r\nAES\r\nDES3\r\nSHA-256\r\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Server", "Microsoft-IIS/10.0")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        body = b"<html><body>401 - Unauthorized</body></html>"
        self.send_response(401)
        self.send_header("WWW-Authenticate", "Negotiate")
        self.send_header("WWW-Authenticate", "NTLM " + self.challenge)
        self.send_header("Server", "Microsoft-IIS/10.0")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def stub_server(ntlm_challenge):
    handler = type("StubHandler", (_StubHandler,), {"challenge": ntlm_challenge})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture(scope="session")
def certipy_fixture() -> Path:
    return FIXTURES / "certipy_find.json"


@pytest.fixture(scope="session")
def intune_fixture() -> Path:
    return FIXTURES / "intune_profiles.json"
