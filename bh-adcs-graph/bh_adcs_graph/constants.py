"""Bit definitions and graph vocabulary.

Sources for the bit values:

- MS-CRTD 2.4 (template ``flags``), 2.2.2 (name flags), 2.26 (enrollment
  flags). Bit names reused verbatim from ``escaudit/escaudit/constants.py``,
  including its ``UNVERIFIED`` markers.
- PKI Solutions EditFlags table for ``policy\\EditFlags`` (H3, ESC6, H8).
- BloodHound OpenGraph payload format: see README for the cited URLs.
"""

TOOL = "bh-adcs-graph"
TOOL_VERSION = "0.1.0"
OPENGRAPH_SOURCE_KIND = "ADCSGraph"

# ---------------------------------------------------------------------------
# Node kinds
# ---------------------------------------------------------------------------
# Reused BloodHound kinds (they exist in BloodHound CE and carry objectid =
# SID or objectGUID). Principals are never declared: edges reference their
# SID and BloodHound merges on objectid.
KIND_USER = "User"
KIND_GROUP = "Group"
KIND_COMPUTER = "Computer"
KIND_CERT_TEMPLATE = "CertTemplate"
KIND_ENTERPRISE_CA = "EnterpriseCA"
KIND_ROOT_CA = "RootCA"
KIND_NTAUTH_STORE = "NTAuthStore"
KIND_ISSUANCE_POLICY = "IssuancePolicy"

# Custom kinds, needed because BloodHound has no node for these objects.
KIND_KRA = "ADCSKRA"
KIND_WEAK_CA_CONFIG = "ADCSWeakCAConfig"
KIND_CONTAINER = "ADCSContainer"

PRINCIPAL_KINDS = frozenset({KIND_USER, KIND_GROUP, KIND_COMPUTER})

# ---------------------------------------------------------------------------
# Edge kinds
# ---------------------------------------------------------------------------
EDGE_ESC2 = "ADCSESC2"
EDGE_ESC5 = "ADCSESC5"
EDGE_ESC17 = "ADCSESC17"
EDGE_ISSUES_CA = "ADCSIssuesCA"
EDGE_UNREVOCABLE = "ADCSUnrevocable"
EDGE_RENEW_PERSIST = "ADCSRenewPersist"
EDGE_WEAK_CA_CONFIG = "ADCSWeakCAConfig"

ADCS_EDGE_KINDS = frozenset(
    {
        EDGE_ESC2,
        EDGE_ESC5,
        EDGE_ESC17,
        EDGE_ISSUES_CA,
        EDGE_UNREVOCABLE,
        EDGE_RENEW_PERSIST,
        EDGE_WEAK_CA_CONFIG,
    }
)

# Every edge carries this property bag (T2 spec). ``evidence`` is a string so
# the payload stays within the OpenGraph property rules (no objects, no null).
REQUIRED_EDGE_PROPERTIES = (
    "template",
    "ca",
    "flags",
    "enrollment_flags",
    "name_flags",
    "edit_flags",
    "evidence",
)

# Allowed endpoint kinds per edge kind. The start of every ESC edge is a
# principal; the end is the object that can be abused.
EDGE_ENDPOINTS = {
    EDGE_ESC2: (PRINCIPAL_KINDS, frozenset({KIND_CERT_TEMPLATE})),
    EDGE_ESC17: (PRINCIPAL_KINDS, frozenset({KIND_CERT_TEMPLATE})),
    EDGE_ISSUES_CA: (PRINCIPAL_KINDS, frozenset({KIND_CERT_TEMPLATE})),
    EDGE_UNREVOCABLE: (PRINCIPAL_KINDS, frozenset({KIND_CERT_TEMPLATE})),
    EDGE_RENEW_PERSIST: (PRINCIPAL_KINDS, frozenset({KIND_CERT_TEMPLATE})),
    EDGE_ESC5: (
        PRINCIPAL_KINDS,
        frozenset(
            {
                KIND_CERT_TEMPLATE,
                KIND_ENTERPRISE_CA,
                KIND_NTAUTH_STORE,
                KIND_ISSUANCE_POLICY,
                KIND_KRA,
                KIND_CONTAINER,
                KIND_COMPUTER,
            }
        ),
    ),
    EDGE_WEAK_CA_CONFIG: (
        frozenset({KIND_ENTERPRISE_CA}),
        frozenset({KIND_WEAK_CA_CONFIG}),
    ),
}

# ---------------------------------------------------------------------------
# Template flags (MS-CRTD 2.4)
# ---------------------------------------------------------------------------
TEMPLATE_FLAG_IS_CA = 0x00000080
TEMPLATE_FLAG_IS_CROSS_CA = 0x00000800
TEMPLATE_FLAG_DONOTPERSISTINDB = 0x00001000

TEMPLATE_FLAGS_ISSUES_CA = TEMPLATE_FLAG_IS_CA | TEMPLATE_FLAG_IS_CROSS_CA
TEMPLATE_FLAGS_UNREVOCABLE = TEMPLATE_FLAG_DONOTPERSISTINDB

TEMPLATE_FLAG_NAMES = {
    TEMPLATE_FLAG_IS_CA: "CT_FLAG_IS_CA",
    TEMPLATE_FLAG_IS_CROSS_CA: "CT_FLAG_IS_CROSS_CA",
    TEMPLATE_FLAG_DONOTPERSISTINDB: "CT_FLAG_DONOTPERSISTINDB",
}

# ---------------------------------------------------------------------------
# Enrollment flags (MS-CRTD 2.26)
# ---------------------------------------------------------------------------
ENROLLMENT_FLAG_PREVIOUS_APPROVAL_VALIDATE_REENROLLMENT = 0x00000040
ENROLLMENT_FLAG_ADD_OCSP_NOCHECK = 0x00001000
ENROLLMENT_FLAG_NOREVOCATIONINFOINISSUEDCERTS = 0x00004000
ENROLLMENT_FLAG_ALLOW_PREVIOUS_APPROVAL_KEYBASEDRENEWAL_VALIDATE_REENROLLMENT = 0x00010000

ENROLLMENT_FLAGS_UNREVOCABLE = ENROLLMENT_FLAG_NOREVOCATIONINFOINISSUEDCERTS
ENROLLMENT_FLAGS_RENEW = (
    ENROLLMENT_FLAG_PREVIOUS_APPROVAL_VALIDATE_REENROLLMENT
    | ENROLLMENT_FLAG_ALLOW_PREVIOUS_APPROVAL_KEYBASEDRENEWAL_VALIDATE_REENROLLMENT
)
# 0x10000 makes the CA ignore the Enroll ACE on renewal (H6).
ENROLLMENT_FLAG_RENEW_BYPASSES_ENROLL = (
    ENROLLMENT_FLAG_ALLOW_PREVIOUS_APPROVAL_KEYBASEDRENEWAL_VALIDATE_REENROLLMENT
)

ENROLLMENT_FLAG_NAMES = {
    ENROLLMENT_FLAG_PREVIOUS_APPROVAL_VALIDATE_REENROLLMENT: "CT_FLAG_PREVIOUS_APPROVAL_VALIDATE_REENROLLMENT",
    ENROLLMENT_FLAG_ADD_OCSP_NOCHECK: "CT_FLAG_ADD_OCSP_NOCHECK",
    ENROLLMENT_FLAG_NOREVOCATIONINFOINISSUEDCERTS: "CT_FLAG_NOREVOCATIONINFOINISSUEDCERTS",
    ENROLLMENT_FLAG_ALLOW_PREVIOUS_APPROVAL_KEYBASEDRENEWAL_VALIDATE_REENROLLMENT: "CT_FLAG_ALLOW_PREVIOUS_APPROVAL_KEYBASEDRENEWAL_VALIDATE_REENROLLMENT",
}

# ---------------------------------------------------------------------------
# Name flags (MS-CRTD 2.2.2)
# ---------------------------------------------------------------------------
NAME_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x00000001

NAME_FLAG_NAMES = {
    NAME_FLAG_ENROLLEE_SUPPLIES_SUBJECT: "CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT",
}

# ---------------------------------------------------------------------------
# EKUs
# ---------------------------------------------------------------------------
EKU_ANY_PURPOSE = "2.5.29.37.0"
EKU_SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
EKU_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
EKU_SMART_CARD_LOGON = "1.3.6.1.4.1.311.20.2.2"
EKU_ENROLLMENT_AGENT = "1.3.6.1.4.1.311.20.2.1"
OID_BASIC_CONSTRAINTS = "2.5.29.19"

# A server-auth-capable EKU set for ADCSESC17, per research/esc17plus.md.
SERVER_AUTH_CAPABLE_EKUS = frozenset(
    {EKU_SERVER_AUTH, EKU_ANY_PURPOSE, EKU_CLIENT_AUTH}
)

# ---------------------------------------------------------------------------
# EditFlags (PKI Solutions policy module table)
# ---------------------------------------------------------------------------
EDITF_DISABLEEXTENSIONLIST = 0x00000004  # H10: honours DisableExtensionList
EDITF_ATTRIBUTEENDDATE = 0x00000020  # H5
EDITF_ATTRIBUTEEKU = 0x00008000  # H3
EDITF_ATTRIBUTESUBJECTALTNAME2 = 0x00040000  # ESC6
EDITF_ENABLELDAPREFERRALS = 0x00080000  # H8

EDIT_FLAG_NAMES = {
    EDITF_DISABLEEXTENSIONLIST: "EDITF_DISABLEEXTENSIONLIST",
    EDITF_ATTRIBUTEENDDATE: "EDITF_ATTRIBUTEENDDATE",
    EDITF_ATTRIBUTEEKU: "EDITF_ATTRIBUTEEKU",
    EDITF_ATTRIBUTESUBJECTALTNAME2: "EDITF_ATTRIBUTESUBJECTALTNAME2",
    EDITF_ENABLELDAPREFERRALS: "EDITF_ENABLELDAPREFERRALS",
}

# Bits that make a CA weak on their own.
WEAK_EDIT_BITS = {
    EDITF_ATTRIBUTEEKU: "H3 request attribute CertificateUsage accepted (0x8000)",
    EDITF_ATTRIBUTESUBJECTALTNAME2: "ESC6 SAN2 accepted on any template (0x40000)",
    EDITF_ENABLELDAPREFERRALS: "H8 cross-forest LDAP referrals (0x80000)",
}

# ---------------------------------------------------------------------------
# Windows access mask and well-known rights
# ---------------------------------------------------------------------------
RIGHT_GENERIC_ALL = 0x10000000
RIGHT_GENERIC_WRITE = 0x40000000
RIGHT_GENERIC_READ = 0x80000000
RIGHT_WRITE_DAC = 0x00040000
RIGHT_WRITE_OWNER = 0x00080000
RIGHT_READ_CONTROL = 0x00020000
RIGHT_DELETE = 0x00010000
RIGHT_CONTROL_ACCESS = 0x00000100
RIGHT_CREATE_CHILD = 0x00000001
RIGHT_DELETE_CHILD = 0x00000002
RIGHT_READ_PROPERTY = 0x00000010
# 0x0020 is DS_WRITE_PROPERTY (WP). 0x0010 is DS_READ_PROPERTY (RP); treating
# it as a write decoded every read-only ACE (0x20094) as object control and
# produced 52 ADCSESC5 edges on the live collection (03/12/2026).
RIGHT_WRITE_PROPERTY = 0x00000020

ENROLL_GUID = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
AUTOENROLL_GUID = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"

# Attributes whose WriteProperty grants control of a PKI object. A scoped
# write to any other attribute (mail, altSecurityIdentities, ...) is not
# ADCSESC5; those belong to the ESC14 rule in escaudit.
ESC5_WRITE_ATTRIBUTES = frozenset(
    {
        "bf967932-0de6-11d0-a285-00aa003049e2",  # cACertificate (NTAuthStore)
        "2a39c5b1-8960-11d1-aebc-0000f80367c1",  # certificateTemplates (EnterpriseCA)
    }
)

# Trustee SIDs that are not identities: CREATOR OWNER, SELF and friends.
# An ACE for one of them says "whoever owns the object", never "an attacker
# holds control", so it is not an ADCSESC5 path.
NOISE_SIDS = frozenset(
    {
        "S-1-3-0",  # CREATOR OWNER
        "S-1-3-1",  # CREATOR GROUP
        "S-1-3-4",  # OWNER RIGHTS
        "S-1-5-10",  # SELF
        "S-1-5-7",  # ANONYMOUS LOGON
    }
)

NOISE_NAMES = frozenset(
    {
        "creator owner",
        "creator group",
        "owner rights",
        "self",
        "anonymous logon",
        "nt authority\\self",
    }
)

# Access-mask bits that hand an attacker control of a PKI object (ADCSESC5).
CONTROL_MASK_BITS = (
    RIGHT_GENERIC_ALL,
    RIGHT_WRITE_DAC,
    RIGHT_WRITE_OWNER,
    RIGHT_WRITE_PROPERTY,
    RIGHT_CREATE_CHILD,
    RIGHT_DELETE_CHILD,
    RIGHT_CONTROL_ACCESS,
    RIGHT_DELETE,
)

# ---------------------------------------------------------------------------
# Privileged principals. Attack paths that start here are not findings.
# ---------------------------------------------------------------------------
DOMAIN_RID_ADMINISTRATOR = 500
DOMAIN_RID_DOMAIN_ADMINS = 512
DOMAIN_RID_DOMAIN_CONTROLLERS = 516
DOMAIN_RID_SCHEMA_ADMINS = 518
DOMAIN_RID_ENTERPRISE_ADMINS = 519
DOMAIN_RID_GROUP_POLICY_CREATOR_OWNERS = 520

HIGH_PRIV_SIDS = frozenset(
    {
        "S-1-5-18",  # SYSTEM
        "S-1-5-19",  # LOCAL SERVICE
        "S-1-5-20",  # NETWORK SERVICE
        "S-1-5-9",  # Enterprise Domain Controllers
        "S-1-5-32-544",  # BUILTIN\Administrators
        "S-1-5-32-548",  # Account Operators
        "S-1-5-32-549",  # Server Operators
        "S-1-5-32-550",  # Print Operators
        "S-1-5-32-551",  # Backup Operators
        "S-1-5-32-552",  # Replicators
    }
)

HIGH_PRIV_RIDS = frozenset(
    {
        DOMAIN_RID_ADMINISTRATOR,
        DOMAIN_RID_DOMAIN_ADMINS,
        DOMAIN_RID_DOMAIN_CONTROLLERS,
        DOMAIN_RID_SCHEMA_ADMINS,
        DOMAIN_RID_ENTERPRISE_ADMINS,
        DOMAIN_RID_GROUP_POLICY_CREATOR_OWNERS,
        517,  # Cert Publishers: built-in PKI publishing group (CA machines)
        521,  # Read-only Domain Controllers
        526,  # Key Admins
        527,  # Enterprise Key Admins
    }
)

# escaudit container labels -> node kind used as an ADCSESC5 target.
CONTAINER_KIND_BY_LABEL = {
    "Certificate Templates": KIND_CONTAINER,
    "Certification Authorities": KIND_CONTAINER,
    "Enrollment Services": KIND_CONTAINER,
    "NTAuthCertificates": KIND_NTAUTH_STORE,
    "KRA": KIND_KRA,
    "OID": KIND_CONTAINER,
    "AIA": KIND_CONTAINER,
    "CDP": KIND_CONTAINER,
}

# Which BH kind a collection object maps to, keyed by lowercased kind label.
COLLECTION_KIND_ALIASES = {
    "certtemplate": KIND_CERT_TEMPLATE,
    "certificatetemplate": KIND_CERT_TEMPLATE,
    "enterpriseca": KIND_ENTERPRISE_CA,
    "rootca": KIND_ROOT_CA,
    "ntauthstore": KIND_NTAUTH_STORE,
    "issuancepolicy": KIND_ISSUANCE_POLICY,
    "computer": KIND_COMPUTER,
    "user": KIND_USER,
    "group": KIND_GROUP,
    "adskra": KIND_KRA,
    "adcscontainer": KIND_CONTAINER,
}
