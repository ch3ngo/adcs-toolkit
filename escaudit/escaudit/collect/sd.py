"""Binary security descriptor helpers (impacket, imported lazily)."""

from __future__ import annotations

import base64

try:  # impacket is a collect-time dependency only
    from impacket.ldap import ldaptypes
    from impacket import uuid as impacket_uuid
except Exception:  # pragma: no cover - exercised only without impacket
    ldaptypes = None
    impacket_uuid = None


def binary_sd_to_sddl(raw: bytes | str | None) -> str | None:
    if raw is None:
        return None
    data = _bytes(raw)
    if data is None or ldaptypes is None:
        return None
    try:
        return ldaptypes.SR_SECURITY_DESCRIPTOR(data=data).formatCanonical()
    except Exception:
        return None


def binary_sd_to_aces(raw: bytes | str | None) -> list[dict]:
    """Return allow/deny ACEs with mask, object type GUID and trustee SID.

    Object ACEs (5/6) carry the extended right or attribute GUID in
    ``ObjectType`` and the class GUID in ``InheritedObjectType``. Enroll and
    AutoEnroll are always object ACEs, so dropping them (the pre-03/12/2026
    behaviour) silently removed every template Enroll grant from the
    collection and made ESC1 unable to fire on live data.
    """
    data = _bytes(raw)
    if data is None or ldaptypes is None:
        return []
    try:
        sd = ldaptypes.SR_SECURITY_DESCRIPTOR(data=data)
        dacl = sd["Dacl"]
        if dacl is None:
            return []
        aces: list[dict] = []
        for ace in dacl.aces:
            ace_type = int(ace["AceType"])
            if ace_type in (0x00, 0x05):  # access-allowed, access-allowed-object
                kind = "allow"
            elif ace_type in (0x01, 0x06):  # access-denied, access-denied-object
                kind = "deny"
            else:
                # Callback and audit ACEs are not grants; skip rather than
                # guess at their meaning.
                continue
            body = ace["Ace"]
            mask = int(body["Mask"]["Mask"])
            object_type = None
            inherited_object_type = None
            fields = getattr(body, "fields", {}) or {}
            if "ObjectType" in fields:
                flags = int(body["Flags"]) if "Flags" in fields else 0
                # ACE_OBJECT_TYPE_PRESENT 0x1 / ACE_INHERITED_OBJECT_TYPE_PRESENT 0x2
                if flags & 0x1:
                    object_type = _guid_text(body["ObjectType"])
                if flags & 0x2:
                    inherited_object_type = _guid_text(body["InheritedObjectType"])
                if not flags:
                    # Some encoders always fill ObjectType; only use it when
                    # it is not the null GUID.
                    object_type = _guid_text(body["ObjectType"])
            try:
                trustee_sid = body["Sid"].formatCanonical()
            except Exception:
                trustee_sid = None
            aces.append(
                {
                    "type": kind,
                    "trustee_sid": trustee_sid,
                    "trustee": None,
                    "mask": mask,
                    "object_type": object_type,
                    "inherited_object_type": inherited_object_type,
                }
            )
        return aces
    except Exception:
        return []


def _guid_text(value: object) -> str | None:
    if value is None or impacket_uuid is None:
        return None
    try:
        text = impacket_uuid.bin_to_string(value)
    except Exception:
        return None
    if not text or text.strip("0-") == "":
        return None
    return text


def _bytes(raw: bytes | str | None) -> bytes | None:
    if raw is None:
        return None
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw)
    text = str(raw).strip()
    if not text:
        return None
    if text.startswith("0x"):
        text = text[2:]
    compact = "".join(text.split())
    try:
        if all(c in "0123456789abcdefABCDEF" for c in compact) and len(compact) % 2 == 0:
            return bytes.fromhex(compact)
        return base64.b64decode(compact, validate=False)
    except Exception:
        return None
