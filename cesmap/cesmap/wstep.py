"""MS-WSTEP RequestSecurityToken (issue) and response parsing.

Citations:

* [MS-WSTEP] 3.1.4.1.2.5 + 4.1.1.1: the issue request is a
  ``wst:RequestSecurityToken`` with ``wst:TokenType`` = X509v3,
  ``wst:RequestType`` = ``.../200512/Issue`` and the DER request in
  ``wsse:BinarySecurityToken`` (EncodingType base64Binary). The example also
  carries a ``ValueType`` ending in ``#PKCS7`` while the payload is a PKCS#10;
  that attribute is reproduced verbatim because that is what a real CES
  receives from the Windows client.
* [MS-WSTEP] 3.1.4.1.3.3: the RSTR may carry ``wstep:DispositionMessage``,
  ``wsse:BinarySecurityToken`` (the issued certificate chain as PKCS#7) and
  ``wstep:RequestID``.
* [MS-WSTEP] 3.1.4.2.1.1: on issuer error the server MUST answer with a SOAP
  fault; on pending it generates a pending RSTR collection. The fault text
  carries the CA HRESULT, which is why codes.py maps CERTSRV_E_*.

The PKCS#7 in the BinarySecurityToken is certs-only SignedData; cryptography's
``load_der_pkcs7_certificates`` handles it. Some servers return a bare DER
certificate instead, so both shapes are accepted.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from xml.etree import ElementTree as ET

from cryptography.hazmat.primitives.serialization import Encoding

from cesmap import codes
from cesmap.soap import (
    ACTION_RST,
    NS_WSSE,
    NS_WST,
    NS_WSTEP,
    REQUEST_TYPE_ISSUE,
    TOKEN_TYPE_X509,
    envelope,
)

ISSUE = "issued"
PENDING = "pending"
DENIED = "denied"
ERROR = "error"
UNKNOWN = "unknown"

_HEX_CODE = re.compile(r"0x([0-9A-Fa-f]{8})")
_DEC_CODE = re.compile(r"(?<![0-9A-Fa-fx])(-?[0-9]{9,11})(?![0-9A-Fa-f])")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _find(node: ET.Element, name: str) -> list[ET.Element]:
    return [element for element in node.iter() if _local(element.tag) == name]


def _first(node: ET.Element, name: str) -> ET.Element | None:
    found = _find(node, name)
    return found[0] if found else None


def _text_of(node: ET.Element | None) -> str | None:
    if node is None or node.text is None:
        return None
    text = node.text.strip()
    return text or None


def build_rst(
    csr_der: bytes,
    url: str,
    username: str | None = None,
    password: str | None = None,
    message_id: str | None = None,
    request_id: str | None = None,
) -> tuple[str, str]:
    """Return ``(xml, action)`` for an MS-WSTEP issue request."""
    encoded = base64.b64encode(csr_der).decode("ascii")
    if request_id:
        request_id_xml = '<wstep:RequestID xmlns:wstep="%s">%s</wstep:RequestID>' % (
            NS_WSTEP,
            request_id,
        )
    else:
        request_id_xml = '<RequestID xsi:nil="true" xmlns="%s"/>' % NS_WSTEP
    body = (
        '<RequestSecurityToken xmlns="%s">'
        "<TokenType>%s</TokenType>"
        "<RequestType>%s</RequestType>"
        '<BinarySecurityToken EncodingType="%s#base64binary" '
        'ValueType="%s#PKCS7" xmlns="%s">%s</BinarySecurityToken>'
        "%s"
        "</RequestSecurityToken>"
        % (
            NS_WST,
            TOKEN_TYPE_X509,
            REQUEST_TYPE_ISSUE,
            NS_WSSE,
            NS_WSSE,
            NS_WSSE,
            encoded,
            request_id_xml,
        )
    )
    xml = envelope(
        ACTION_RST,
        url,
        body,
        message_id=message_id,
        username=username,
        password=password,
    )
    return xml, ACTION_RST


@dataclass
class WSTEPResult:
    state: str = UNKNOWN
    disposition: str | None = None
    request_id: str | None = None
    certificate_pems: list[bytes] = field(default_factory=list)
    error_code: int | None = None
    error_name: str | None = None
    message: str | None = None
    http_status: int | None = None
    raw: str | None = None

    @property
    def issued(self) -> bool:
        return self.state == ISSUE and bool(self.certificate_pems)

    def summary(self) -> str:
        parts = ["state=%s" % self.state]
        if self.disposition:
            parts.append("disposition=%r" % self.disposition)
        if self.request_id:
            parts.append("requestID=%s" % self.request_id)
        if self.error_code is not None:
            parts.append(codes.describe(self.error_code))
        return " ".join(parts)


def _decode_token(raw: str) -> list[bytes]:
    """Decode a BinarySecurityToken into PEM certificates.

    Returns leaf-first order as sent by the server.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import pkcs7

    cleaned = "".join(raw.split())
    try:
        blob = base64.b64decode(cleaned, validate=False)
    except (binascii.Error, ValueError):
        return []

    certificates: list[x509.Certificate] = []
    try:
        certificates = list(pkcs7.load_der_pkcs7_certificates(blob))
    except Exception:
        certificates = []
    if not certificates:
        try:
            certificates = [x509.load_der_x509_certificate(blob)]
        except Exception:
            certificates = []
    if not certificates and cleaned.startswith("LS0t"):  # "---" in base64, PEM inside
        try:
            pem = base64.b64decode(cleaned)
            certificates = [x509.load_pem_x509_certificate(pem)]
        except Exception:
            certificates = []
    return [certificate.public_bytes(Encoding.PEM) for certificate in certificates]


def extract_hresult(text: str) -> int | None:
    """Find an HRESULT in a fault body: 0x8009xxxx first, then decimal."""
    for match in _HEX_CODE.finditer(text):
        value = int(match.group(1), 16)
        if 0x80000000 <= value <= 0xFFFFFFFF:
            return value
    for match in _DEC_CODE.finditer(text):
        value = int(match.group(1))
        if value < 0:
            value &= 0xFFFFFFFF
        if 0x80090000 <= value <= 0x8009FFFF:
            return value
    return None


def parse_rstr(xml_text: str | bytes, http_status: int | None = None) -> WSTEPResult:
    """Parse an RSTR collection or a SOAP fault into a :class:`WSTEPResult`.

    The document is parsed even when the HTTP status is not 200, because WCF
    can return a fault with 500 and some proxies rewrite the status.
    """
    if isinstance(xml_text, bytes):
        text = xml_text.decode("utf-8", "replace")
    else:
        text = xml_text
    result = WSTEPResult(http_status=http_status, raw=text)

    try:
        root = ET.fromstring(text.strip().encode("utf-8"))
    except ET.ParseError:
        result.state = ERROR
        result.message = "response is not XML"
        return result

    fault = _first(root, "Fault")
    if fault is not None:
        reason = _text_of(_first(fault, "Text")) or _text_of(_first(fault, "faultstring"))
        detail = ""
        detail_node = _first(fault, "Detail")
        if detail_node is not None:
            detail = " ".join(part.strip() for part in detail_node.itertext() if part.strip())
        combined = " ".join(part for part in (reason, detail) if part)
        result.message = combined or "SOAP fault"
        code = extract_hresult(combined) or extract_hresult(text)
        if code is not None:
            result.error_code = code
            result.error_name = codes.name_for(code)
        result.state = DENIED
        return result

    response = _first(root, "RequestSecurityTokenResponse")
    if response is None:
        result.state = ERROR
        result.message = "no RequestSecurityTokenResponse and no Fault"
        return result

    result.disposition = _text_of(_first(response, "DispositionMessage"))
    result.request_id = _text_of(_first(response, "RequestID"))

    tokens = []
    requested = _first(response, "RequestedSecurityToken")
    if requested is not None:
        tokens.extend(_find(requested, "BinarySecurityToken"))
    tokens.extend(_find(response, "BinarySecurityToken"))
    seen: set[str] = set()
    for token in tokens:
        raw = _text_of(token) or ""
        if not raw or raw in seen:
            continue
        seen.add(raw)
        result.certificate_pems.extend(_decode_token(raw))

    if result.certificate_pems:
        result.state = ISSUE
        return result

    disposition = (result.disposition or "").lower()
    if "denied" in disposition:
        result.state = DENIED
        result.message = result.disposition
        return result
    if "issued" in disposition or "installed" in disposition:
        result.state = UNKNOWN
        result.message = "server reported %r but sent no certificate" % result.disposition
        return result
    if "pending" in disposition or result.request_id:
        result.state = PENDING
        result.message = result.disposition or "pending, no disposition text"
        return result
    result.state = UNKNOWN
    result.message = result.disposition or "empty response"
    return result
