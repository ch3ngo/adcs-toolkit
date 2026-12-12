"""Constants used by the OID/link analysis."""

from __future__ import annotations

OID_CERTIFICATE_POLICIES = "2.5.29.32"
OID_ANY_PURPOSE = "2.5.29.37.0"
OID_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
OID_PKINIT_CLIENT_AUTH = "1.3.6.1.5.2.3.4"
OID_SMART_CARD_LOGON = "1.3.6.1.4.1.311.20.2.2"
OID_SERVER_AUTH = "1.3.6.1.5.5.7.3.1"

CLIENT_AUTH_EKUS = frozenset(
    {
        OID_CLIENT_AUTH,
        OID_PKINIT_CLIENT_AUTH,
        OID_SMART_CARD_LOGON,
        OID_ANY_PURPOSE,
    }
)

ENROLLMENT_RIGHT_GUID = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
AUTOENROLL_RIGHT_GUID = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"
ALL_ATTRIBUTES_GUID = "00000000-0000-0000-0000-000000000000"

SID_EVERYONE = "S-1-1-0"
SID_AUTHENTICATED_USERS = "S-1-5-11"

RID_DOMAIN_USERS = 513
RID_DOMAIN_COMPUTERS = 515
RID_DOMAIN_CONTROLLERS = 516

DEFAULT_LOW_PRIV = (
    {"name": "Everyone", "sid": SID_EVERYONE},
    {"name": "Authenticated Users", "sid": SID_AUTHENTICATED_USERS},
    {"name": "Domain Users", "sid": None, "rid": RID_DOMAIN_USERS},
    {"name": "Domain Computers", "sid": None, "rid": RID_DOMAIN_COMPUTERS},
    {"name": "Domain Controllers", "sid": None, "rid": RID_DOMAIN_CONTROLLERS},
)

# msPKI-Enrollment-Flag 0x20000 (MS-CRTD 2.26): the CA intersects the
# template policy list with the policies named in the request.
CT_FLAG_ISSUANCE_POLICIES_FROM_REQUEST = 0x00020000

GROUP_SCOPE_BITS = {
    0x00000002: "Global",
    0x00000004: "DomainLocal",
    0x00000008: "Universal",
}


def group_scope(group_type: int | str | None) -> str | None:
    try:
        value = int(group_type) if group_type is not None else 0
    except (TypeError, ValueError):
        return None
    # A negative groupType is the security-group form with the high bit set.
    value &= 0x7FFFFFFF
    names = [name for bit, name in GROUP_SCOPE_BITS.items() if value & bit]
    return names[0] if names else None


def is_security_group(group_type: int | str | None) -> bool | None:
    try:
        value = int(group_type) if group_type is not None else None
    except (TypeError, ValueError):
        return None
    if value is None:
        return None
    return value < 0


__all__ = [
    "ALL_ATTRIBUTES_GUID",
    "AUTOENROLL_RIGHT_GUID",
    "CLIENT_AUTH_EKUS",
    "CT_FLAG_ISSUANCE_POLICIES_FROM_REQUEST",
    "DEFAULT_LOW_PRIV",
    "ENROLLMENT_RIGHT_GUID",
    "OID_CERTIFICATE_POLICIES",
    "group_scope",
    "is_security_group",
]
