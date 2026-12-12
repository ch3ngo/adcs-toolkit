"""Named constants for AD CS attributes and CA configuration.

Values come from the project research set (the author's lab research notes, which
quotes MS-CRTD, MS-WCCE, MS-ICPR and PKI Solutions directly). A constant that
could not be confirmed against those sources carries an ``UNVERIFIED``
comment; the decoder never invents a name for a bit it does not know and
falls back to the raw hex value instead.
"""

from __future__ import annotations

# --------------------------------------------------------------------------
# OIDs
# --------------------------------------------------------------------------

OID_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
OID_SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
OID_CODE_SIGNING = "1.3.6.1.5.5.7.3.3"
OID_ANY_PURPOSE = "2.5.29.37.0"
OID_PKINIT_CLIENT_AUTH = "1.3.6.1.5.2.3.4"
OID_SMART_CARD_LOGON = "1.3.6.1.4.1.311.20.2.2"
OID_CERT_REQUEST_AGENT = "1.3.6.1.4.1.311.20.2.1"
OID_OCSP_SIGNING = "1.3.6.1.5.5.7.3.9"
OID_EFS = "1.3.6.1.4.1.311.10.3.4"

# SID security extension added by patched CAs (KB5014754 / ESC16 / ESC9).
OID_NTDS_CA_SECURITY_EXT = "1.3.6.1.4.1.311.25.2"
OID_NTDS_CA_SECURITY_EXT_OBJECT = "1.3.6.1.4.1.311.25.2.1"

# Microsoft Application Policies extension (ESC15).
OID_APPLICATION_POLICIES = "1.3.6.1.4.1.311.21.10"
OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_CERTIFICATE_POLICIES = "2.5.29.32"

# EKUs that let a certificate authenticate in some context.
CLIENT_AUTH_EKUS = frozenset(
    {
        OID_CLIENT_AUTH,
        OID_PKINIT_CLIENT_AUTH,
        OID_SMART_CARD_LOGON,
        OID_ANY_PURPOSE,
    }
)
SERVER_AUTH_EKUS = frozenset({OID_SERVER_AUTH, OID_ANY_PURPOSE})

# Extended rights on AD CS objects.
ENROLLMENT_RIGHT_GUID = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
AUTOENROLL_RIGHT_GUID = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"
ALL_ATTRIBUTES_GUID = "00000000-0000-0000-0000-000000000000"

# Well-known SIDs and RIDs.
SID_EVERYONE = "S-1-1-0"
SID_AUTHENTICATED_USERS = "S-1-5-11"
SID_NT_AUTHORITY_SYSTEM = "S-1-5-18"
SID_ENTERPRISE_DOMAIN_CONTROLLERS = "S-1-5-9"

RID_DOMAIN_ADMINS = 512
RID_DOMAIN_USERS = 513
RID_DOMAIN_COMPUTERS = 515
RID_DOMAIN_CONTROLLERS = 516
RID_ENTERPRISE_ADMINS = 519

# Principals treated as low privileged unless --principal adds more.
DEFAULT_LOW_PRIV = (
    {"name": "Everyone", "sid": SID_EVERYONE},
    {"name": "Authenticated Users", "sid": SID_AUTHENTICATED_USERS},
    {"name": "Domain Users", "sid": None, "rid": RID_DOMAIN_USERS},
    {"name": "Domain Computers", "sid": None, "rid": RID_DOMAIN_COMPUTERS},
    {"name": "Domain Controllers", "sid": None, "rid": RID_DOMAIN_CONTROLLERS},
)

# --------------------------------------------------------------------------
# Which trustees count as low privileged when the document is inferred
# (analyze --infer-principals, the default since 03/12/2026).
# --------------------------------------------------------------------------
# A specific user account (alice, bob, carol, a service account) holds no
# built-in authority, so an ACE granted to it is a finding. Built-in groups
# and the accounts that own tier-0 are not.
PRIVILEGED_RIDS = frozenset(
    {
        500,  # Administrator
        502,  # krbtgt
        512,  # Domain Admins
        516,  # Domain Controllers
        517,  # Cert Publishers (CA machines, PKI publishing role)
        518,  # Schema Admins
        519,  # Enterprise Admins
        520,  # Group Policy Creator Owners
        521,  # Read-only Domain Controllers
        526,  # Key Admins
        527,  # Enterprise Key Admins
    }
)

PRIVILEGED_SIDS = frozenset(
    {
        "S-1-5-9",  # Enterprise Domain Controllers
        "S-1-5-18",  # SYSTEM
        "S-1-5-19",  # LOCAL SERVICE
        "S-1-5-20",  # NETWORK SERVICE
        "S-1-5-32-544",  # BUILTIN\\Administrators
        "S-1-5-32-548",  # Account Operators
        "S-1-5-32-549",  # Server Operators
        "S-1-5-32-550",  # Print Operators
        "S-1-5-32-551",  # Backup Operators
        "S-1-5-32-552",  # Replicators
    }
)

# Trustee SIDs that are not identities at all. An ACE for one of these says
# "whoever owns the object" or "anyone", which the default principal list
# already models; inferring them adds a duplicate.
NON_PRINCIPAL_SIDS = frozenset(
    {
        "S-1-1-0",  # Everyone
        "S-1-3-0",  # CREATOR OWNER
        "S-1-3-1",  # CREATOR GROUP
        "S-1-3-4",  # OWNER RIGHTS
        "S-1-5-7",  # ANONYMOUS LOGON
        "S-1-5-10",  # SELF
        "S-1-5-11",  # Authenticated Users
    }
)

NON_PRINCIPAL_NAMES = frozenset(
    {
        "creator owner",
        "creator group",
        "owner rights",
        "self",
        "everyone",
        "authenticated users",
        "anonymous logon",
        "nt authority\\self",
    }
)

# --------------------------------------------------------------------------
# pKICertificateTemplate.flags (MS-CRTD 2.4)
# --------------------------------------------------------------------------
# Only the values named in the research set are listed. Bits 0x20, 0x40,
# 0x10000 and 0x20000 are also used by MS-CRTD 2.4 but their exact names were
# not confirmed from those sources here, so they decode as raw bits.
TEMPLATE_FLAGS = {
    0x00000080: "CT_FLAG_IS_CA",
    0x00000200: "CT_FLAG_ADD_TEMPLATE_NAME",
    0x00000800: "CT_FLAG_IS_CROSS_CA",
    0x00001000: "CT_FLAG_DONOTPERSISTINDB",
}

# --------------------------------------------------------------------------
# msPKI-Enrollment-Flag (MS-CRTD 2.26)
# --------------------------------------------------------------------------
ENROLLMENT_FLAGS = {
    0x00000001: "CT_FLAG_INCLUDE_SYMMETRIC_ALGORITHMS",
    0x00000002: "CT_FLAG_PEND_ALL_REQUESTS",
    0x00000004: "CT_FLAG_PUBLISH_TO_KRA_CONTAINER",
    0x00000008: "CT_FLAG_PUBLISH_TO_DS",
    0x00000010: "CT_FLAG_AUTO_ENROLLMENT_CHECK_USER_DS_CERTIFICATE",  # UNVERIFIED
    0x00000020: "CT_FLAG_AUTO_ENROLLMENT",  # UNVERIFIED
    0x00000040: "CT_FLAG_PREVIOUS_APPROVAL_VALIDATE_REENROLLMENT",
    0x00000100: "CT_FLAG_USER_INTERACTION_REQUIRED",  # UNVERIFIED
    0x00000200: "CT_FLAG_REMOVE_INVALID_CERTIFICATE_FROM_PERSONAL_STORE",  # UNVERIFIED
    0x00000800: "CT_FLAG_ALLOW_ENROLL_ON_BEHALF_OF",
    0x00001000: "CT_FLAG_ADD_OCSP_NOCHECK",
    0x00004000: "CT_FLAG_NOREVOCATIONINFOINISSUEDCERTS",
    0x00010000: "CT_FLAG_ALLOW_PREVIOUS_APPROVAL_KEYBASEDRENEWAL_VALIDATE_REENROLLMENT",
    0x00020000: "CT_FLAG_ISSUANCE_POLICIES_FROM_REQUEST",
    0x00080000: "CT_FLAG_NO_SECURITY_EXTENSION",
}

# --------------------------------------------------------------------------
# msPKI-Certificate-Name-Flag (MS-CRTD 2.2.2)
# --------------------------------------------------------------------------
NAME_FLAGS = {
    0x00000001: "CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT",
    0x00000008: "CT_FLAG_OLD_CERT_SUPPLIES_SUBJECT_AND_ALT_NAME",
    0x00010000: "CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME",  # UNVERIFIED
    0x00400000: "CT_FLAG_SUBJECT_ALT_REQUIRE_DOMAIN_DNS",
    0x00800000: "CT_FLAG_SUBJECT_ALT_REQUIRE_SPN",
    0x01000000: "CT_FLAG_SUBJECT_ALT_REQUIRE_DIRECTORY_GUID",  # UNVERIFIED
    0x02000000: "CT_FLAG_SUBJECT_ALT_REQUIRE_UPN",
    0x04000000: "CT_FLAG_SUBJECT_ALT_REQUIRE_EMAIL",  # UNVERIFIED
    0x08000000: "CT_FLAG_SUBJECT_ALT_REQUIRE_DNS",
    0x10000000: "CT_FLAG_SUBJECT_REQUIRE_DNS_AS_CN",
    0x20000000: "CT_FLAG_SUBJECT_REQUIRE_EMAIL",
    0x40000000: "CT_FLAG_SUBJECT_REQUIRE_COMMON_NAME",
    0x80000000: "CT_FLAG_SUBJECT_REQUIRE_DIRECTORY_PATH",
}

# --------------------------------------------------------------------------
# msPKI-Private-Key-Flag (MS-CRTD 2.30)
# --------------------------------------------------------------------------
PRIVATE_KEY_FLAGS = {
    0x00000001: "CT_FLAG_REQUIRE_PRIVATE_KEY_ARCHIVAL",
    0x00000010: "CT_FLAG_EXPORTABLE_KEY",
    0x00000020: "CT_FLAG_STRONG_KEY_PROTECTION_REQUIRED",
    0x00000040: "CT_FLAG_REQUIRE_ALTERNATE_SIGNATURE_ALGORITHM",
    0x00000080: "CT_FLAG_REQUIRE_SAME_KEY_RENEWAL",
}

# --------------------------------------------------------------------------
# CA policy EditFlags (policy\EditFlags)
# --------------------------------------------------------------------------
EDITF_REQUESTEXTENSIONLIST = 0x00000002  # UNVERIFIED name
EDITF_DISABLEEXTENSIONLIST = 0x00000004  # H10: honours DisableExtensionList
EDITF_ADDOLDKEYUSAGE = 0x00000008  # UNVERIFIED name
EDITF_ADDOLDCERTTYPE = 0x00000010  # UNVERIFIED name
EDITF_ATTRIBUTEENDDATE = 0x00000020  # H5
EDITF_BASICCONSTRAINTSCRITICAL = 0x00000040  # UNVERIFIED name
EDITF_BASICCONSTRAINTSCA = 0x00000080  # UNVERIFIED name
EDITF_ENABLEAKIKEYID = 0x00000100  # UNVERIFIED name
EDITF_ATTRIBUTEEKU = 0x00008000  # H3 (PKI Solutions: AttributeEKU)
EDITF_ATTRIBUTESUBJECTALTNAME2 = 0x00040000  # ESC6
EDITF_ENABLELDAPREFERRALS = 0x00080000  # H8 (PKI Solutions: EnableLDAPReferrals)
EDITF_ENABLECHASECLIENTDC = 0x00100000  # H14 (EnableChaseClientDC)
EDITF_AUDITCERTTEMPLATELOAD = 0x00200000  # T5
EDITF_ENABLEDEFAULTSMIME = 0x00010000  # UNVERIFIED name
EDITF_ENABLEKEYTEMPORALCERTVALPERIOD = 0x01000000  # UNVERIFIED name

EDIT_FLAGS = {
    EDITF_REQUESTEXTENSIONLIST: "EDITF_REQUESTEXTENSIONLIST",
    EDITF_DISABLEEXTENSIONLIST: "EDITF_DISABLEEXTENSIONLIST",
    EDITF_ADDOLDKEYUSAGE: "EDITF_ADDOLDKEYUSAGE",
    EDITF_ADDOLDCERTTYPE: "EDITF_ADDOLDCERTTYPE",
    EDITF_ATTRIBUTEENDDATE: "EDITF_ATTRIBUTEENDDATE",
    EDITF_BASICCONSTRAINTSCRITICAL: "EDITF_BASICCONSTRAINTSCRITICAL",
    EDITF_BASICCONSTRAINTSCA: "EDITF_BASICCONSTRAINTSCA",
    EDITF_ENABLEAKIKEYID: "EDITF_ENABLEAKIKEYID",
    EDITF_ATTRIBUTEEKU: "EDITF_ATTRIBUTEEKU",
    EDITF_ATTRIBUTESUBJECTALTNAME2: "EDITF_ATTRIBUTESUBJECTALTNAME2",
    EDITF_ENABLELDAPREFERRALS: "EDITF_ENABLELDAPREFERRALS",
    EDITF_ENABLECHASECLIENTDC: "EDITF_ENABLECHASECLIENTDC",
    EDITF_AUDITCERTTEMPLATELOAD: "EDITF_AUDITCERTTEMPLATELOAD",
    EDITF_ENABLEDEFAULTSMIME: "EDITF_ENABLEDEFAULTSMIME",
    EDITF_ENABLEKEYTEMPORALCERTVALPERIOD: "EDITF_ENABLEKEYTEMPORALCERTVALPERIOD",
}

# --------------------------------------------------------------------------
# CA InterfaceFlags (MS-ICPR, ESC11)
# --------------------------------------------------------------------------
IF_NOREMOTEICERTREQUEST = 0x00000002
IF_NORPCICERTREQUEST = 0x00000008
IF_ENFORCEENCRYPTICERTREQUEST = 0x00000200
IF_ENFORCEENCRYPTICERTADMIN = 0x00000400

# CA security descriptor role bits (MS-CSRA CA rights). UNVERIFIED: the values
# are the commonly implemented ones, but were not re-read from MS-CSRA for
# this block. Confirm on lab.local with `certutil -getreg CA\Security` and a
# known officer before treating a mask-derived ESC7 as final.
CA_ACCESS_ADMIN = 0x00000001  # ManageCA
CA_ACCESS_OFFICER = 0x00000002  # ManageCertificates
CA_ACCESS_AUDITOR = 0x00000004  # UNVERIFIED
CA_ACCESS_OPERATOR = 0x00000008  # UNVERIFIED
CA_ACCESS_READ = 0x00000100  # UNVERIFIED

INTERFACE_FLAGS = {
    IF_NOREMOTEICERTREQUEST: "IF_NOREMOTEICERTREQUEST",
    IF_NORPCICERTREQUEST: "IF_NORPCICERTREQUEST",
    IF_ENFORCEENCRYPTICERTREQUEST: "IF_ENFORCEENCRYPTICERTREQUEST",
    IF_ENFORCEENCRYPTICERTADMIN: "IF_ENFORCEENCRYPTICERTADMIN",
}

# --------------------------------------------------------------------------
# Decoding helpers
# --------------------------------------------------------------------------


def decode_mask(value: int | str | None, table: dict[int, str]) -> list[str]:
    """Return the named bits of ``value`` present in ``table``, plus raw bits.

    Bits without a verified name are reported as ``BIT_0x...`` so a finding
    never claims meaning it cannot support.
    """
    mask = as_int(value)
    names = [name for bit, name in sorted(table.items()) if mask & bit]
    known = 0
    for bit in table:
        known |= bit
    unknown = mask & ~known
    bit = 1
    while unknown:
        if unknown & bit:
            names.append(f"BIT_0x{bit:08x}")
            unknown &= ~bit
        bit <<= 1
    return names


def as_int(value: object, default: int = 0) -> int:
    """Coerce an LDAP/registry/JSON integer, hex string or decimal string."""
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, (list, tuple)):
        return as_int(value[0], default) if value else default
    text = str(value).strip()
    try:
        if text.lower().startswith("0x"):
            return int(text, 16)
        return int(text, 10)
    except ValueError:
        return default
