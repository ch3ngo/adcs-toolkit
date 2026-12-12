"""Unauthenticated NDES endpoint probe and NTLM challenge decoder.

Two endpoints are checked, both documented parts of the NDES role:

* ``/certsrv/mscep_admin/`` - the SCEP administration page (challenge
  password distribution). Anonymous reachability is the interesting result.
* ``/certsrv/mscep/mscep.dll?operation=GetCACaps`` - the SCEP capability
  exchange, which answers anonymously by design.

The probe never sends credentials. If the server offers NTLM, the type 2
challenge is decoded into the target name and AV pairs (NetBIOS and DNS
domain/host), which is the information leak H16 describes.
"""

from __future__ import annotations

import base64
import binascii
import json
import ssl
import struct
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

NTLM_AV_NAMES = {
    1: "nb_computer_name",
    2: "nb_domain_name",
    3: "dns_computer_name",
    4: "dns_domain_name",
    5: "dns_tree_name",
    6: "flags",
    7: "timestamp",
    8: "restrictions",
    9: "target_name",
    10: "channel_bindings",
}

ENDPOINTS = (
    ("mscep_admin", "/certsrv/mscep_admin/"),
    ("mscep_caps", "/certsrv/mscep/mscep.dll?operation=GetCACaps"),
)


@dataclass
class ProbeCheck:
    name: str
    url: str
    method: str = "GET"
    status: int | None = None
    reason: str | None = None
    server: str | None = None
    www_authenticate: list[str] = field(default_factory=list)
    auth_schemes: list[str] = field(default_factory=list)
    ntlm: dict[str, Any] | None = None
    body_prefix: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "url": self.url,
            "method": self.method,
            "status": self.status,
            "reason": self.reason,
            "server": self.server,
            "www_authenticate": self.www_authenticate,
            "auth_schemes": self.auth_schemes,
            "ntlm": self.ntlm,
            "body_prefix": self.body_prefix,
            "error": self.error,
        }


def decode_ntlm_challenge(value: str) -> dict[str, Any] | None:
    """Decode a base64 NTLMSSP type 2 message. Returns None if it is not one."""
    try:
        raw = base64.b64decode(value.strip(), validate=False)
    except (binascii.Error, ValueError):
        return None
    if len(raw) < 48 or raw[:8] != b"NTLMSSP\x00":
        return None
    if struct.unpack_from("<I", raw, 8)[0] != 2:
        return None

    flags = struct.unpack_from("<I", raw, 20)[0]
    server_challenge = raw[24:32].hex()

    tn_len, _tn_max, tn_off = struct.unpack_from("<HHI", raw, 12)
    target_name = ""
    if tn_len and tn_off + tn_len <= len(raw):
        target_name = raw[tn_off:tn_off + tn_len].decode("utf-16-le", "replace")

    av_pairs: dict[str, Any] = {}
    ti_len, _ti_max, ti_off = struct.unpack_from("<HHI", raw, 40)
    position = ti_off
    end = min(ti_off + ti_len, len(raw))
    while position + 4 <= end:
        av_id, av_len = struct.unpack_from("<HH", raw, position)
        position += 4
        if av_id == 0:
            break
        chunk = raw[position:position + av_len]
        position += av_len
        name = NTLM_AV_NAMES.get(av_id, f"av_{av_id}")
        if av_id in (7, 8, 10, 6):
            av_pairs[name] = chunk.hex()
        else:
            av_pairs[name] = chunk.decode("utf-16-le", "replace").rstrip("\x00")

    return {
        "type": 2,
        "flags": f"0x{flags:08x}",
        "server_challenge": server_challenge,
        "target_name": target_name,
        "av_pairs": av_pairs,
        "domain": av_pairs.get("nb_domain_name") or av_pairs.get("dns_domain_name"),
        "host": av_pairs.get("nb_computer_name") or av_pairs.get("dns_computer_name"),
        "dns_domain": av_pairs.get("dns_domain_name"),
        "dns_host": av_pairs.get("dns_computer_name"),
    }


def _auth_schemes(headers: list[str]) -> list[str]:
    schemes: list[str] = []
    for header in headers:
        token = header.strip().split(" ", 1)[0].rstrip(",").upper()
        if token and token not in schemes:
            schemes.append(token)
    return schemes


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        # Returning None makes urllib raise HTTPError for the 3xx, which the
        # caller records as a normal response. A redirect to an identity
        # provider should not be followed during an audit.
        return None


def _ssl_context(verify_tls: bool) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if not verify_tls:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


NEGOTIATE_FLAGS = (
    0x00000001  # UNICODE
    | 0x00000002  # OEM
    | 0x00000004  # REQUEST_TARGET
    | 0x00000200  # NTLM
    | 0x00008000  # ALWAYS_SIGN
    | 0x00080000  # EXTENDED_SESSIONSECURITY
    | 0x20000000  # 128
    | 0x80000000  # 56
)


def ntlm_type1() -> bytes:
    """A minimal NTLMSSP NEGOTIATE message.

    IIS advertises ``WWW-Authenticate: NTLM`` without a token on the first
    401, so the type 2 challenge (and the AV pairs that name the domain and
    host) only appears after the client sends a type 1. This is the
    unauthenticated half of the handshake: no credentials are involved.
    """
    return (
        b"NTLMSSP\x00"
        + struct.pack("<I", 1)
        + struct.pack("<I", NEGOTIATE_FLAGS)
        + struct.pack("<HHI", 0, 0, 32)
        + struct.pack("<HHI", 0, 0, 32)
    )


def _ntlm_second_leg(url: str, timeout: float, verify_tls: bool) -> tuple[list[str], int | None]:
    """Send a type 1 and return the WWW-Authenticate values of the 401."""
    token = base64.b64encode(ntlm_type1()).decode()
    request = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": "intunehunt/0.1 (AD CS research; unauthenticated probe)",
            "Accept": "*/*",
            "Authorization": "NTLM " + token,
        },
    )
    opener = urllib.request.build_opener(
        _NoRedirect(),
        urllib.request.HTTPSHandler(context=_ssl_context(verify_tls)),
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            return list(response.headers.get_all("WWW-Authenticate") or []), response.status
    except urllib.error.HTTPError as error:
        headers = error.headers.get_all("WWW-Authenticate") if error.headers else None
        return list(headers or []), error.code
    except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError):
        return [], None


def check(url: str, name: str, timeout: float = 10.0, verify_tls: bool = False) -> ProbeCheck:
    result = ProbeCheck(name=name, url=url)
    request = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": "intunehunt/0.1 (AD CS research; unauthenticated probe)",
            "Accept": "*/*",
        },
    )
    opener = urllib.request.build_opener(
        _NoRedirect(),
        urllib.request.HTTPSHandler(context=_ssl_context(verify_tls)),
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            result.status = response.status
            result.reason = response.reason
            result.server = response.headers.get("Server")
            headers = response.headers.get_all("WWW-Authenticate") or []
            result.www_authenticate = list(headers)
            result.auth_schemes = _auth_schemes(result.www_authenticate)
            body = response.read(512)
            result.body_prefix = body.decode("utf-8", "replace").strip()[:200]
    except urllib.error.HTTPError as error:
        result.status = error.code
        result.reason = error.reason
        result.server = error.headers.get("Server") if error.headers else None
        headers = error.headers.get_all("WWW-Authenticate") if error.headers else None
        result.www_authenticate = list(headers or [])
        result.auth_schemes = _auth_schemes(result.www_authenticate)
        try:
            body = error.read(512)
            result.body_prefix = body.decode("utf-8", "replace").strip()[:200]
        except Exception:  # pragma: no cover - body already consumed by urllib
            pass
    except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError) as error:
        result.error = f"{type(error).__name__}: {getattr(error, 'reason', error)}"

    for header in result.www_authenticate:
        if header.upper().startswith("NTLM ") and len(header) > 5:
            decoded = decode_ntlm_challenge(header[5:])
            if decoded:
                result.ntlm = decoded
                break

    # IIS sends a bare "NTLM" on the first 401; the type 2 token (and the
    # AV pairs that leak the domain and host) needs a type 1 round trip.
    if result.ntlm is None and "NTLM" in result.auth_schemes:
        headers, _ = _ntlm_second_leg(url, timeout, verify_tls)
        result.www_authenticate = result.www_authenticate + headers
        for header in headers:
            if header.upper().startswith("NTLM ") and len(header) > 5:
                decoded = decode_ntlm_challenge(header[5:])
                if decoded:
                    result.ntlm = decoded
                    break

    return result


def probe(target: str, timeout: float = 10.0, verify_tls: bool = False) -> dict[str, Any]:
    """Probe both NDES endpoints under the target's origin."""
    parsed = urllib.parse.urlsplit(target if "://" in target else "https://" + target)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    checks = [
        check(origin + path, name, timeout=timeout, verify_tls=verify_tls)
        for name, path in ENDPOINTS
    ]

    admin = next((c for c in checks if c.name == "mscep_admin"), None)
    return {
        "target": origin,
        "checks": [c.to_dict() for c in checks],
        "admin_anonymous": bool(admin and admin.status == 200),
        "ntlm_negotiated": any(c.ntlm for c in checks),
    }


def dumps(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=2, sort_keys=True)
