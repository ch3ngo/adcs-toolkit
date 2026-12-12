"""HTTP transport for CEP/CES with the authentication modes witnesses use.

Modes:

* ``none``   no credentials. This is the anonymous CEP disclosure test.
* ``basic``  HTTP Basic. IIS on a CES *UsernamePassword* virtual directory
             accepts Basic when the site enables it.
* ``wsse``   WS-Security UsernameToken in the SOAP header (MS-XCEP 4.1.1.1).
             This is what the *UsernamePassword* CEP/CES bindings actually
             expect; HTTP Basic alone usually gets a 401 from WCF.
* ``ntlm``   connection-oriented NTLM over HTTP, the same handshake the relay
             plugin replays. IIS offers it unless the site is Kerberos-only.
* ``kerberos`` SPNEGO via python-gssapi with the default credential cache
             (run kinit first). No Kerberos ticket reading is done here.

Every mode returns the HTTP status and the offered auth schemes, because the
"anonymous or 401, and which schemes" pair is the evidence for H15 step 4.
"""

from __future__ import annotations

import base64
import re
import ssl
import urllib.parse
from dataclasses import dataclass, field
from http.client import HTTPConnection, HTTPSConnection

from cesmap.soap import soap_content_type

_REQUEST_HEADERS = {
    "User-Agent": "cesmap/0.1 (Windows Enrollment Client compatible)",
    "Accept": "application/soap+xml, text/xml, */*",
    "Cache-Control": "no-cache",
    "Connection": "keep-alive",
}

_SCHEME = re.compile(r"^\s*([A-Za-z]+)")


@dataclass
class Response:
    status: int
    body: str
    headers: dict[str, str] = field(default_factory=dict)
    auth_offered: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def challenged(self) -> bool:
        return self.status == 401


def offered_schemes(values: list[str] | str | None) -> list[str]:
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    schemes: list[str] = []
    for value in values:
        for part in str(value).split(","):
            match = _SCHEME.match(part)
            if match:
                scheme = match.group(1)
                if scheme.lower() not in ("basic", "ntlm", "negotiate", "digest", "bearer") and len(scheme) > 12:
                    continue
                if scheme not in schemes:
                    schemes.append(scheme)
    return schemes


def _split_url(url: str) -> tuple[str, str, int, str, str]:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("url must start with http:// or https://")
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    return parsed.scheme, host, port, path, parsed.query


class _TLS:
    def __init__(self, verify: bool):
        self.verify = verify

    def context(self) -> ssl.SSLContext:
        if not self.verify:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            return context
        return ssl.create_default_context()


def post(
    url: str,
    body: str,
    action: str,
    auth: str = "none",
    username: str | None = None,
    password: str | None = None,
    domain: str = "",
    timeout: int = 30,
    verify: bool = False,
) -> Response:
    """POST a SOAP body to ``url`` using the requested auth mode."""
    scheme, host, port, path, query = _split_url(url)
    target = path + (("?" + query) if query else "")
    headers = dict(_REQUEST_HEADERS)
    headers["Content-Type"] = soap_content_type(action)
    auth = (auth or "none").lower()

    if auth in ("none", "wsse"):
        return _http_post(scheme, host, port, target, body, headers, timeout, verify)
    if auth == "basic":
        if not username:
            raise ValueError("--auth basic needs -u and -p")
        token = base64.b64encode(("%s:%s" % (username, password or "")).encode()).decode()
        headers["Authorization"] = "Basic " + token
        return _http_post(scheme, host, port, target, body, headers, timeout, verify)
    if auth == "ntlm":
        if not username:
            raise ValueError("--auth ntlm needs -u and -p")
        return _post_ntlm(
            scheme, host, port, target, body, headers, username, password or "", domain, timeout, verify
        )
    if auth == "kerberos":
        return _post_kerberos(scheme, host, port, target, body, headers, timeout, verify)
    raise ValueError("unknown auth mode %r (none|basic|wsse|ntlm|kerberos)" % auth)


def _http_post(
    scheme: str,
    host: str,
    port: int,
    target: str,
    body: str,
    headers: dict[str, str],
    timeout: int,
    verify: bool,
) -> Response:
    if scheme == "https":
        connection: HTTPConnection = HTTPSConnection(host, port, timeout=timeout, context=_TLS(verify).context())
    else:
        connection = HTTPConnection(host, port, timeout=timeout)
    payload = body.encode("utf-8")
    headers = dict(headers)
    headers["Content-Length"] = str(len(payload))
    try:
        connection.request("POST", target, body=payload, headers=headers)
        raw = connection.getresponse()
        data = raw.read().decode("utf-8", "replace")
        all_www = raw.headers.get_all("WWW-Authenticate") or []
        return Response(
            status=raw.status,
            body=data,
            headers={key: value for key, value in raw.getheaders()},
            auth_offered=offered_schemes(all_www),
        )
    finally:
        connection.close()


def _post_ntlm(
    scheme: str,
    host: str,
    port: int,
    target: str,
    body: str,
    headers: dict[str, str],
    username: str,
    password: str,
    domain: str,
    timeout: int,
    verify: bool,
) -> Response:
    """Connection-oriented NTLM: unauthenticated POST, Type1, Type3.

    Mirrors impacket's HTTPRelayClient handshake (clients/httprelayclient.py),
    which is the same code path used against a real IIS CEP/CES.
    """
    from impacket.ntlm import NTLMAuthChallenge, getNTLMSSPType1, getNTLMSSPType3

    if scheme == "https":
        connection: HTTPConnection = HTTPSConnection(host, port, timeout=timeout, context=_TLS(verify).context())
    else:
        connection = HTTPConnection(host, port, timeout=timeout)
    payload = body.encode("utf-8")
    base_headers = dict(headers)
    base_headers["Content-Length"] = str(len(payload))
    try:
        connection.request("POST", target, body=payload, headers=base_headers)
        raw = connection.getresponse()
        data = raw.read()
        offered = offered_schemes(raw.headers.get_all("WWW-Authenticate") or [])
        if raw.status != 401:
            return Response(raw.status, data.decode("utf-8", "replace"), dict(raw.getheaders()), offered)

        www = " ".join(raw.headers.get_all("WWW-Authenticate") or [])
        method = "NTLM" if "NTLM" in www.upper().replace("NEGOTIATE", "") else "Negotiate"
        if method not in ("NTLM", "Negotiate"):
            return Response(raw.status, data.decode("utf-8", "replace"), dict(raw.getheaders()), offered)

        type1 = getNTLMSSPType1("", domain, signingRequired=False)
        first = base64.b64encode(type1.getData() if hasattr(type1, "getData") else bytes(type1)).decode()
        step_headers = dict(base_headers)
        step_headers["Authorization"] = "%s %s" % (method, first)
        connection.request("POST", target, body=payload, headers=step_headers)
        raw = connection.getresponse()
        data = raw.read()
        if raw.status != 401:
            return Response(raw.status, data.decode("utf-8", "replace"), dict(raw.getheaders()), offered)
        www = " ".join(raw.headers.get_all("WWW-Authenticate") or [])
        match = re.search(r"(?:NTLM|Negotiate)\s+([A-Za-z0-9+/=]+)", www)
        if not match:
            return Response(raw.status, data.decode("utf-8", "replace"), dict(raw.getheaders()), offered)
        challenge = NTLMAuthChallenge(base64.b64decode(match.group(1)))
        type3 = getNTLMSSPType3(type1, challenge, username, password, domain)
        authenticate = type3[1] if isinstance(type3, tuple) else type3
        blob = authenticate.getData() if hasattr(authenticate, "getData") else bytes(authenticate)
        final_headers = dict(base_headers)
        final_headers["Authorization"] = "%s %s" % (method, base64.b64encode(blob).decode())
        connection.request("POST", target, body=payload, headers=final_headers)
        raw = connection.getresponse()
        data = raw.read()
        return Response(raw.status, data.decode("utf-8", "replace"), dict(raw.getheaders()), offered)
    finally:
        connection.close()


def _post_kerberos(
    scheme: str,
    host: str,
    port: int,
    target: str,
    body: str,
    headers: dict[str, str],
    timeout: int,
    verify: bool,
) -> Response:
    """SPNEGO with the default ccache (kinit first), via python-gssapi."""
    try:
        import gssapi
    except ImportError as error:  # pragma: no cover - environment dependent
        raise RuntimeError(
            "--auth kerberos needs python3-gssapi (pip install gssapi) and a TGT from kinit"
        ) from error

    service = "HTTP@%s" % host
    name = gssapi.Name(service, gssapi.NameType.hostbased_service)
    context = gssapi.SecurityContext(name=name, usage="initiate")
    token = context.step()

    if scheme == "https":
        connection: HTTPConnection = HTTPSConnection(host, port, timeout=timeout, context=_TLS(verify).context())
    else:
        connection = HTTPConnection(host, port, timeout=timeout)
    payload = body.encode("utf-8")
    base_headers = dict(headers)
    base_headers["Content-Length"] = str(len(payload))
    try:
        for _ in range(4):
            step_headers = dict(base_headers)
            if token:
                step_headers["Authorization"] = "Negotiate " + base64.b64encode(token).decode()
            connection.request("POST", target, body=payload, headers=step_headers)
            raw = connection.getresponse()
            data = raw.read()
            offered = offered_schemes(raw.headers.get_all("WWW-Authenticate") or [])
            if raw.status != 401:
                return Response(raw.status, data.decode("utf-8", "replace"), dict(raw.getheaders()), offered)
            www = " ".join(raw.headers.get_all("WWW-Authenticate") or [])
            match = re.search(r"Negotiate\s+([A-Za-z0-9+/=]+)", www)
            if not match:
                return Response(raw.status, data.decode("utf-8", "replace"), dict(raw.getheaders()), offered)
            token = context.step(base64.b64decode(match.group(1)))
        return Response(401, "", {}, offered)
    finally:
        connection.close()
