"""SOAP envelope construction shared by MS-XCEP and MS-WSTEP.

Citation map (all section numbers are from the current published revisions):

* [MS-XCEP] 3.1.4.1.2.1: ``GetPolicies`` is
  ``<sequence><client/><requestFilter/></sequence>``, both children required,
  ``requestFilter`` nillable. 3.1.4.1.3.9 defines ``Client`` as
  ``<lastUpdate/><preferredLanguage/>``.
* [MS-XCEP] 3.1.4.1.1 and 4.1.1.1: the ``wsa:Action`` for the request is
  ``http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy/IPolicy/GetPolicies``
  and the response action ends in ``.../GetPoliciesResponse``.
* [MS-WSTEP] 3.1.4.1.2.5 / 4.1.1.1: the RST action is
  ``http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RST/wstep``
  and the RSTR action is the same prefix with ``RSTRC/wstep``.
* [MS-WSTEP] 3.1.4.1.3.3: ``wsse:BinarySecurityToken`` carries the DER
  certificate request, base64 encoded, and the request format follows
  [MS-WCCE] 2.2.2.6 (PKCS#10 here).

The envelope is SOAP 1.2 with WS-Addressing 2005/08 headers, which is what
the Windows enrollment client sends (MS-XCEP 4.1.1.1).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

NS_SOAP = "http://www.w3.org/2003/05/soap-envelope"
NS_WSA = "http://www.w3.org/2005/08/addressing"
NS_WST = "http://docs.oasis-open.org/ws-sx/ws-trust/200512"
NS_WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
NS_WSU = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
NS_XCEP = "http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy"
NS_WSTEP = "http://schemas.microsoft.com/windows/pki/2009/01/enrollment"
NS_AUTH = "http://schemas.xmlsoap.org/ws/2006/12/authorization"

ACTION_GET_POLICIES = NS_XCEP + "/IPolicy/GetPolicies"
ACTION_GET_POLICIES_RESPONSE = NS_XCEP + "/IPolicy/GetPoliciesResponse"
ACTION_RST = NS_WSTEP + "/RST/wstep"
ACTION_RSTRC = NS_WSTEP + "/RSTRC/wstep"

TOKEN_TYPE_X509 = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3"
REQUEST_TYPE_ISSUE = NS_WST + "/Issue"


def new_message_id() -> str:
    return "urn:uuid:%s" % uuid.uuid4()


def _utc(stamp: datetime) -> str:
    return stamp.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _security_header(
    username: str | None,
    password: str | None,
    lifetime_seconds: int = 300,
) -> str:
    """``wsse:Security`` block with a timestamp and, optionally, a UsernameToken.

    MS-XCEP 4.1.1.1 shows exactly this shape for username/password policy
    servers: ``u:Timestamp`` plus ``o:UsernameToken`` with plaintext
    ``o:Password`` (WS-Security UsernameToken profile 1.0, no digest). This is
    only acceptable over TLS, which every supported CEP/CES binding requires.
    """
    now = datetime.now(timezone.utc)
    created = _utc(now)
    expires = _utc(now + timedelta(seconds=lifetime_seconds))
    token = ""
    if username is not None:
        token = (
            '<o:UsernameToken u:Id="uuid-%s-1">'
            "<o:Username>%s</o:Username>"
            "<o:Password>%s</o:Password>"
            "</o:UsernameToken>"
            % (uuid.uuid4(), _xml(username), _xml(password or ""))
        )
    return (
        '<o:Security s:mustUnderstand="1" xmlns:o="%s">'
        '<u:Timestamp u:Id="_0"><u:Created>%s</u:Created><u:Expires>%s</u:Expires></u:Timestamp>'
        "%s"
        "</o:Security>" % (NS_WSSE, created, expires, token)
    )


def _xml(value: str) -> str:
    return (
        str(value)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def envelope(
    action: str,
    to: str,
    body: str,
    message_id: str | None = None,
    username: str | None = None,
    password: str | None = None,
) -> str:
    """Wrap ``body`` in the SOAP 1.2 envelope the Windows client emits."""
    mid = message_id or new_message_id()
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<s:Envelope xmlns:s="%s" xmlns:a="%s" xmlns:u="%s" xmlns:wsse="%s" '
        'xmlns:wst="%s" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
        'xmlns:xsd="http://www.w3.org/2001/XMLSchema">'
        "<s:Header>"
        '<a:Action s:mustUnderstand="1">%s</a:Action>'
        "<a:MessageID>%s</a:MessageID>"
        "<a:ReplyTo><a:Address>http://www.w3.org/2005/08/addressing/anonymous</a:Address></a:ReplyTo>"
        '<a:To s:mustUnderstand="1">%s</a:To>'
        "%s"
        "</s:Header>"
        "<s:Body>%s</s:Body>"
        "</s:Envelope>"
        % (
            NS_SOAP,
            NS_WSA,
            NS_WSU,
            NS_WSSE,
            NS_WST,
            action,
            mid,
            _xml(to),
            _security_header(username, password),
            body,
        )
    )


def soap_content_type(action: str) -> str:
    """SOAP 1.2 carries the action in the Content-Type (WCF on IIS expects it)."""
    return 'application/soap+xml; charset=utf-8; action="%s"' % action


def build_get_policies(
    url: str,
    last_update: str | None = None,
    preferred_language: str | None = None,
    username: str | None = None,
    password: str | None = None,
    message_id: str | None = None,
) -> tuple[str, str]:
    """Return ``(xml, action)`` for an MS-XCEP GetPolicies request.

    ``client`` must carry ``lastUpdate`` and ``preferredLanguage`` (MS-XCEP
    3.1.4.1.3.9). The Windows client sends ``0001-01-01T00:00:00`` for a first
    retrieval (MS-XCEP 4.1.1.1) and an xs:nil for the language when it does not
    care, so both are reproduced here.
    """
    if last_update:
        last = "<lastUpdate>%s</lastUpdate>" % _xml(last_update)
    else:
        last = "<lastUpdate>0001-01-01T00:00:00</lastUpdate>"
    if preferred_language:
        lang = "<preferredLanguage>%s</preferredLanguage>" % _xml(preferred_language)
    else:
        lang = '<preferredLanguage xsi:nil="true"/>'
    body = (
        '<GetPolicies xmlns="%s">'
        "<client>%s%s</client>"
        '<requestFilter xsi:nil="true"/>'
        "</GetPolicies>" % (NS_XCEP, last, lang)
    )
    xml = envelope(
        ACTION_GET_POLICIES,
        url,
        body,
        message_id=message_id,
        username=username,
        password=password,
    )
    return xml, ACTION_GET_POLICIES
