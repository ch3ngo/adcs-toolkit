"""Windows AD CS HRESULT names returned by CES/WSTEP.

The mapping is generated from the local mingw-w64 ``winerror.h``
(``/usr/share/mingw-w64/include/winerror.h``) and extended with the codes that
header predates. Names and numeric values match the Win32 error list
(learn.microsoft.com/windows/win32/com/com-error-codes-4) and the signed
header used by the Windows SDK; the values were cross-checked against
``winresult`` (docs.rs) which mirrors the SDK names.

Only CERTSRV_E_* is relevant here: MS-WSTEP section 3.1.4.2.1.1 requires the
server to answer with a SOAP fault when the Issuer (the CA) returns an error,
and the CA returns these HRESULTs.
"""

from __future__ import annotations

# name -> HRESULT
CERTSRV_E: dict[str, int] = {
    "CERTSRV_E_BAD_REQUESTSUBJECT": 0x80094001,
    "CERTSRV_E_NO_REQUEST": 0x80094002,
    "CERTSRV_E_BAD_REQUESTSTATUS": 0x80094003,
    "CERTSRV_E_PROPERTY_EMPTY": 0x80094004,
    "CERTSRV_E_INVALID_CA_CERTIFICATE": 0x80094005,
    "CERTSRV_E_SERVER_SUSPENDED": 0x80094006,
    "CERTSRV_E_ENCODING_LENGTH": 0x80094007,
    "CERTSRV_E_ROLECONFLICT": 0x80094008,
    "CERTSRV_E_RESTRICTEDOFFICER": 0x80094009,
    "CERTSRV_E_KEY_ARCHIVAL_NOT_CONFIGURED": 0x8009400A,
    "CERTSRV_E_NO_VALID_KRA": 0x8009400B,
    "CERTSRV_E_BAD_REQUEST_KEY_ARCHIVAL": 0x8009400C,
    "CERTSRV_E_NO_CAADMIN_DEFINED": 0x8009400D,
    "CERTSRV_E_BAD_RENEWAL_CERT_ATTRIBUTE": 0x8009400E,
    "CERTSRV_E_NO_DB_SESSIONS": 0x8009400F,
    "CERTSRV_E_ALIGNMENT_FAULT": 0x80094010,
    "CERTSRV_E_ENROLL_DENIED": 0x80094011,
    "CERTSRV_E_TEMPLATE_DENIED": 0x80094012,
    "CERTSRV_E_DOWNLEVEL_DC_SSL_OR_UPGRADE": 0x80094013,
    "CERTSRV_E_ADMIN_DENIED_REQUEST": 0x80094014,
    "CERTSRV_E_NO_POLICY_SERVER": 0x80094015,
    "CERTSRV_E_WEAK_SIGNATURE_OR_KEY": 0x80094016,
    "CERTSRV_E_KEY_ATTESTATION_NOT_SUPPORTED": 0x80094017,
    "CERTSRV_E_ENCRYPTION_CERT_REQUIRED": 0x80094018,
    "CERTSRV_E_UNSUPPORTED_CERT_TYPE": 0x80094800,
    "CERTSRV_E_NO_CERT_TYPE": 0x80094801,
    "CERTSRV_E_TEMPLATE_CONFLICT": 0x80094802,
    "CERTSRV_E_SUBJECT_ALT_NAME_REQUIRED": 0x80094803,
    "CERTSRV_E_ARCHIVED_KEY_REQUIRED": 0x80094804,
    "CERTSRV_E_SMIME_REQUIRED": 0x80094805,
    "CERTSRV_E_BAD_RENEWAL_SUBJECT": 0x80094806,
    "CERTSRV_E_BAD_TEMPLATE_VERSION": 0x80094807,
    "CERTSRV_E_TEMPLATE_POLICY_REQUIRED": 0x80094808,
    "CERTSRV_E_SIGNATURE_POLICY_REQUIRED": 0x80094809,
    "CERTSRV_E_SIGNATURE_COUNT": 0x8009480A,
    "CERTSRV_E_SIGNATURE_REJECTED": 0x8009480B,
    "CERTSRV_E_ISSUANCE_POLICY_REQUIRED": 0x8009480C,
    "CERTSRV_E_SUBJECT_UPN_REQUIRED": 0x8009480D,
    "CERTSRV_E_SUBJECT_DIRECTORY_GUID_REQUIRED": 0x8009480E,
    "CERTSRV_E_SUBJECT_DNS_REQUIRED": 0x8009480F,
    "CERTSRV_E_ARCHIVED_KEY_UNEXPECTED": 0x80094810,
    "CERTSRV_E_KEY_LENGTH": 0x80094811,
    "CERTSRV_E_SUBJECT_EMAIL_REQUIRED": 0x80094812,
    "CERTSRV_E_UNKNOWN_CERT_TYPE": 0x80094813,
    "CERTSRV_E_CERT_TYPE_OVERLAP": 0x80094814,
    "CERTSRV_E_TOO_MANY_SIGNATURES": 0x80094815,
    "CERTSRV_E_RENEWAL_BAD_PUBLIC_KEY": 0x80094816,
    "CERTSRV_E_INVALID_EK": 0x80094817,
    "CERTSRV_E_INVALID_IDBINDING": 0x80094818,
    "CERTSRV_E_INVALID_ATTESTATION": 0x80094819,
    "CERTSRV_E_KEY_ATTESTATION": 0x8009481A,
    "CERTSRV_E_CORRUPT_KEY_ATTESTATION": 0x8009481B,
    "CERTSRV_E_EXPIRED_CHALLENGE": 0x8009481C,
    "CERTSRV_E_INVALID_RESPONSE": 0x8009481D,
    "CERTSRV_E_INVALID_REQUESTID": 0x8009481E,
    "CERTSRV_E_REQUEST_PRECERTIFICATE_MISMATCH": 0x8009481F,
    "CERTSRV_E_PENDING_CLIENT_RESPONSE": 0x80094820,
    "CERTSRV_E_SEC_EXT_DIRECTORY_SID_REQUIRED": 0x80094821,
}

# Short description per name, taken from the Win32 error list. Kept short so
# the CLI can print "0x80094012 CERTSRV_E_TEMPLATE_DENIED (the permission on
# the template do not allow this caller to enroll)".
MESSAGES: dict[str, str] = {
    "CERTSRV_E_ENROLL_DENIED": "the CA permissions do not allow this caller to enroll",
    "CERTSRV_E_TEMPLATE_DENIED": "the template permissions do not allow this caller to enroll",
    "CERTSRV_E_UNSUPPORTED_CERT_TYPE": "the template is not published (enabled) on this CA",
    "CERTSRV_E_NO_CERT_TYPE": "the request carries no template information",
    "CERTSRV_E_TEMPLATE_CONFLICT": "conflicting template information in the request",
    "CERTSRV_E_SUBJECT_ALT_NAME_REQUIRED": "the template requires a subjectAltName the request did not carry",
    "CERTSRV_E_BAD_TEMPLATE_VERSION": "the request template version is newer than the CA knows",
    "CERTSRV_E_KEY_LENGTH": "the public key is below the template minimum",
    "CERTSRV_E_NO_POLICY_SERVER": "no enrollment policy server could be located",
    "CERTSRV_E_ADMIN_DENIED_REQUEST": "a CA manager or administrator denied the request",
    "CERTSRV_E_RESTRICTEDOFFICER": "restricted certificate manager cannot manage this requester",
    "CERTSRV_E_PENDING_CLIENT_RESPONSE": "the request is locked against edits until the client responds",
    "CERTSRV_E_INVALID_REQUESTID": "the request ID is missing or invalid",
    "CERTSRV_E_SEC_EXT_DIRECTORY_SID_REQUIRED": "the AD SID is unavailable for the security extension",
    "CERTSRV_E_WEAK_SIGNATURE_OR_KEY": "signature algorithm or key length below the system minimum",
}

# 0x80094014, 0x80094015, 0x80094815, 0x80094816 and everything from
# 0x80094817 up are absent from the mingw header; they come from the Win32
# error list and winresult. Flagged here so the provenance is explicit.
_ADDED_FROM_WIN32_LIST = {
    "CERTSRV_E_ADMIN_DENIED_REQUEST",
    "CERTSRV_E_NO_POLICY_SERVER",
    "CERTSRV_E_TOO_MANY_SIGNATURES",
    "CERTSRV_E_RENEWAL_BAD_PUBLIC_KEY",
    "CERTSRV_E_INVALID_EK",
    "CERTSRV_E_INVALID_IDBINDING",
    "CERTSRV_E_INVALID_ATTESTATION",
    "CERTSRV_E_KEY_ATTESTATION",
    "CERTSRV_E_CORRUPT_KEY_ATTESTATION",
    "CERTSRV_E_EXPIRED_CHALLENGE",
    "CERTSRV_E_INVALID_RESPONSE",
    "CERTSRV_E_INVALID_REQUESTID",
    "CERTSRV_E_REQUEST_PRECERTIFICATE_MISMATCH",
    "CERTSRV_E_PENDING_CLIENT_RESPONSE",
    "CERTSRV_E_SEC_EXT_DIRECTORY_SID_REQUIRED",
}

BY_VALUE: dict[int, str] = {value: name for name, value in CERTSRV_E.items()}


def name_for(value: int) -> str | None:
    """Return the CERTSRV_E_* name for a 32-bit HRESULT, or None."""
    return BY_VALUE.get(value & 0xFFFFFFFF)


def describe(value: int) -> str:
    """One-line human form: '0x80094012 CERTSRV_E_TEMPLATE_DENIED (text)'."""
    name = name_for(value)
    if name is None:
        return "0x%08X (unmapped HRESULT)" % (value & 0xFFFFFFFF)
    text = MESSAGES.get(name)
    if text:
        return "0x%08X %s (%s)" % (value & 0xFFFFFFFF, name, text)
    return "0x%08X %s" % (value & 0xFFFFFFFF, name)
