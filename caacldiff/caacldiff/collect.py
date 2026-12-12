"""Collection: live RPC/LDAP and offline files.

Only this module imports impacket and ldap3, and only inside the functions
that need them, so the parser and the diff run on a machine without either.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

CERTSVC = r"SYSTEM\CurrentControlSet\Services\CertSvc\Configuration"

WELL_KNOWN_SIDS = {
    "S-1-1-0": "Everyone",
    "S-1-5-7": "Anonymous Logon",
    "S-1-5-9": "Enterprise Domain Controllers",
    "S-1-5-10": "Self",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-18": "LOCAL SYSTEM",
    "S-1-5-19": "LOCAL SERVICE",
    "S-1-5-20": "NETWORK SERVICE",
    "S-1-5-32-544": "BUILTIN\\Administrators",
    "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-5-32-546": "BUILTIN\\Guests",
    "S-1-5-32-548": "BUILTIN\\Account Operators",
    "S-1-5-32-549": "BUILTIN\\Server Operators",
    "S-1-5-32-550": "BUILTIN\\Print Operators",
    "S-1-5-32-551": "BUILTIN\\Backup Operators",
    "S-1-3-0": "Creator Owner",
    "S-1-3-1": "Creator Group",
}

# Domain RID suffix -> name. Used when the domain SID itself is unknown.
WELL_KNOWN_RIDS = {
    500: "Administrator",
    502: "krbtgt",
    512: "Domain Admins",
    513: "Domain Users",
    515: "Domain Computers",
    516: "Domain Controllers",
    519: "Enterprise Admins",
    520: "Group Policy Creator Owners",
    521: "Read-only Domain Controllers",
    526: "Key Admins",
    527: "Enterprise Key Admins",
}


def well_known_name(sid: str | None) -> str | None:
    if not sid:
        return None
    if sid in WELL_KNOWN_SIDS:
        return WELL_KNOWN_SIDS[sid]
    parts = sid.split("-")
    if len(parts) >= 7 and parts[0].upper() == "S" and parts[1] == "1" and parts[2] == "5" and parts[3] == "21":
        try:
            rid = int(parts[-1])
        except ValueError:
            return None
        return WELL_KNOWN_RIDS.get(rid)
    return None


# --------------------------------------------------------------------------
# Offline inputs
# --------------------------------------------------------------------------


def load_bytes(path: str) -> bytes:
    return Path(path).read_bytes()


def looks_like_text(raw: bytes) -> bool:
    if not raw:
        return False
    sample = raw[:4096]
    if b"\x00" in sample:
        return False
    printable = sum(1 for byte in sample if 9 <= byte <= 13 or 32 <= byte < 127)
    return printable / len(sample) > 0.9


def load_registry_blob(path: str) -> dict:
    """Read a registry `Security` value from a raw file or a hex dump.

    Accepted text: one long hex string, `certutil -getreg CA\\Security` output,
    or a `0000  01 00 ...` hex dump. A binary file is passed through; the
    parser scans it for the descriptor.
    """
    raw = load_bytes(path)
    from .sd import find_sd_offset, SecurityDescriptorError

    if not looks_like_text(raw):
        try:
            offset, _parsed = find_sd_offset(raw)
        except SecurityDescriptorError:
            return {"kind": "binary", "path": path, "data": raw, "sd_offset": None, "error": "no descriptor found in binary file"}
        return {"kind": "binary", "path": path, "data": raw, "sd_offset": offset, "error": None}

    text = raw.decode("utf-8", errors="replace")
    blob = parse_hex_blob(text)
    if blob is None:
        # The file may be raw binary that happened to decode as text.
        try:
            offset, _parsed = find_sd_offset(raw)
        except SecurityDescriptorError:
            return {"kind": "text", "path": path, "data": None, "sd_offset": None, "error": "no hex bytes and no descriptor in file"}
        return {"kind": "binary", "path": path, "data": raw, "sd_offset": offset, "error": None}
    try:
        offset, _parsed = find_sd_offset(blob)
    except SecurityDescriptorError:
        offset = None
    return {"kind": "text", "path": path, "data": blob, "sd_offset": offset, "error": None}


def load_ad_sd(path: str) -> dict:
    """Read the AD `nTSecurityDescriptor` from a .bin, hex dump or SDDL file."""
    from .sd import SecurityDescriptorError, find_sd_offset, parse_sddl

    raw = load_bytes(path)
    text = raw.decode("utf-8", errors="replace") if looks_like_text(raw) else None
    if text is not None and _looks_like_sddl(text):
        return {
            "kind": "sddl",
            "path": path,
            "sddl": text.strip(),
            "aces": parse_sddl(text),
            "data": None,
            "sd_offset": None,
            "error": None,
        }

    try:
        offset, _parsed = find_sd_offset(raw)
        return {"kind": "binary", "path": path, "data": raw, "sd_offset": offset, "error": None}
    except SecurityDescriptorError as exc:
        binary_error = str(exc)

    if text is not None:
        blob = parse_hex_blob(text)
        if blob is not None:
            try:
                offset, _parsed = find_sd_offset(blob)
                return {"kind": "hex", "path": path, "data": blob, "sd_offset": offset, "error": None}
            except SecurityDescriptorError:
                pass
    return {"kind": "binary", "path": path, "data": raw, "sd_offset": None, "error": binary_error}


def _looks_like_sddl(text: str) -> bool:
    stripped = text.strip()
    return stripped.startswith("O:") or stripped.startswith("D:") or "D:(A;" in stripped or "D:(D;" in stripped


_PAIR = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{2}(?![0-9a-fA-F])")


def parse_hex_blob(text: str) -> bytes | None:
    """Extract one hex byte string from certutil output or a hex dump.

    Lines that are not hex (the `CertUtil:` footer, for example) are ignored.
    A line is accepted when everything after an optional `NAME =` is pure hex,
    or when it starts with a hex offset column followed by hex pairs.
    """
    chunks: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        # A classic hex dump: offset column, then pairs, possibly ASCII last.
        # Checked first because the offset would otherwise look like data.
        dump = re.match(r"^[0-9a-fA-F]{4,16}\s+[0-9a-fA-F]{2}(\s|$)", stripped)
        if dump and "=" not in stripped:
            match = re.match(r"^[0-9a-fA-F]{4,16}[: ]\s*(.+)$", stripped)
            body = match.group(1)
            if "  " in body:
                body = body.split("  ")[0]
            tokens = _PAIR.findall(body)
            if tokens:
                chunks.append("".join(tokens))
            continue

        candidate = stripped
        if "=" in stripped:
            candidate = stripped.split("=", 1)[1].strip()
        compact = re.sub(r"[\s,]", "", candidate)
        if compact.lower().startswith("0x"):
            compact = compact[2:]
        if compact and len(compact) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact):
            chunks.append(compact)

    blob = "".join(chunks)
    if not blob or len(blob) % 2:
        return None
    try:
        return bytes.fromhex(blob)
    except ValueError:
        return None


def load_sid_map(path: str | None) -> dict:
    if not path:
        return {}
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("--sid-map must be a JSON object of SID -> name")
    return {str(key): str(value) for key, value in data.items()}


# --------------------------------------------------------------------------
# Live CA registry
# --------------------------------------------------------------------------


def read_registry_security(host: str, ca_name: str | None, username: str, password: str | None) -> dict:
    result = {"kind": "live", "host": host, "ca_name": ca_name, "data": None, "sd_offset": None, "error": None}
    try:
        from impacket.dcerpc.v5 import rrp, transport
    except Exception as exc:  # pragma: no cover - dependency check
        result["error"] = f"impacket not available: {exc}"
        return result

    try:
        transport_obj = transport.DCERPCTransportFactory(rf"ncacn_np:{host}[\pipe\winreg]")
        transport_obj.set_credentials(username, password or "", "")
        dce = transport_obj.get_dce_rpc()
        dce.connect()
        dce.bind(rrp.MSRPC_UUID_RRP)
    except Exception as exc:  # pragma: no cover - live only
        result["error"] = f"registry RPC failed: {exc}"
        return result

    try:
        hklm = rrp.hOpenLocalMachine(dce)["phKey"]
        certsvc = rrp.hBaseRegOpenKey(dce, hklm, CERTSVC, samDesired=rrp.MAXIMUM_ALLOWED)["phkResult"]
        name = ca_name or _first_subkey(dce, certsvc)
        result["ca_name"] = name
        if not name:
            result["error"] = "no CA subkey under CertSvc\\Configuration"
            return result
        ca_key = rrp.hBaseRegOpenKey(dce, certsvc, name, samDesired=rrp.MAXIMUM_ALLOWED)["phkResult"]
        value_type, data = _value(dce, ca_key, "Security")
        if value_type is None or data is None:
            result["error"] = "Security value not readable (needs read access on the CA config key)"
            return result
        if isinstance(data, (bytes, bytearray)):
            raw = bytes(data)
        else:
            raw = bytes.fromhex(str(data))
        result["data"] = raw
        result["sd_offset"] = None
    except Exception as exc:  # pragma: no cover - live only
        result["error"] = f"CA security read failed: {exc}"
    finally:
        try:
            dce.disconnect()
        except Exception:
            pass
    return result


def _first_subkey(dce, key) -> str | None:
    from impacket.dcerpc.v5 import rrp

    try:
        return rrp.hBaseRegEnumKey(dce, key, 0)["lpNameOut"].rstrip("\x00")
    except Exception:
        return None


def _value(dce, key, name):
    from impacket.dcerpc.v5 import rrp

    try:
        response = rrp.hBaseRegQueryValue(dce, key, name)
    except Exception:
        return None, None
    # impacket's hBaseRegQueryValue returns a plain (type, data) tuple on
    # current builds; the mocked tests return a dict. Accept both.
    if isinstance(response, tuple):
        return response[0], response[1]
    return response["lpType"], response["lpData"]


# --------------------------------------------------------------------------
# Live AD
# --------------------------------------------------------------------------


def connect_ldap(dc_ip: str, username: str, password: str | None, timeout: int = 15):
    from ldap3 import ALL, NTLM, SIMPLE, Connection, Server

    server = Server(dc_ip, get_info=ALL, connect_timeout=timeout)
    if "\\" in username:
        domain, user = username.split("\\", 1)
        connection = Connection(
            server,
            user=user,
            password=password or "",
            authentication=NTLM,
            auto_bind=True,
            receive_timeout=timeout,
        )
    else:
        connection = Connection(
            server,
            user=username,
            password=password or "",
            authentication=SIMPLE,
            auto_bind=True,
            receive_timeout=timeout,
        )
    return server, connection


def naming_contexts(server, connection) -> tuple[str | None, str | None]:
    info = getattr(server, "info", None)
    config_nc = None
    default_nc = None
    if info is not None and getattr(info, "other", None):
        config_nc = _first(info.other.get("configurationNamingContext"))
        default_nc = _first(info.other.get("defaultNamingContext"))
    if not config_nc or not default_nc:
        from ldap3 import BASE

        connection.search("", "(objectClass=*)", search_scope=BASE, attributes=["configurationNamingContext", "defaultNamingContext"])
        if connection.entries:
            entry = connection.entries[0]
            config_nc = config_nc or str(entry.configurationNamingContext) or None
            default_nc = default_nc or str(entry.defaultNamingContext) or None
    return config_nc, default_nc


def _first(value):
    if isinstance(value, (list, tuple)):
        return str(value[0]) if value else None
    return str(value) if value else None


def read_ad_security(dc_ip: str, ca_name: str, username: str, password: str | None) -> dict:
    result = {"kind": "live", "dc_ip": dc_ip, "ca_name": ca_name, "data": None, "sddl": None, "error": None}
    try:
        server, connection = connect_ldap(dc_ip, username, password)
    except Exception as exc:  # pragma: no cover - live only
        result["error"] = f"LDAP bind failed: {exc}"
        return result
    try:
        from ldap3 import BASE

        config_nc, _default_nc = naming_contexts(server, connection)
        if not config_nc:
            result["error"] = "could not read configurationNamingContext from the rootDSE"
            return result
        # The CA role ACL mirror in AD is the pKIEnrollmentService object under
        # CN=Enrollment Services (what certsrv.msc's Security tab writes and what
        # Certipy reads for ESC7). The object under CN=Certification Authorities
        # is the CA certificate publication object and carries a different ACL;
        # reading it produced a bogus diff, so the container is configurable and
        # defaults to Enrollment Services.
        container = os.environ.get("CAACLDIFF_AD_CONTAINER", "Enrollment Services")
        base = f"CN={_escape_dn(ca_name)},CN={container},CN=Public Key Services,CN=Services,{config_nc}"
        # nTSecurityDescriptor needs the SD flags control (MS-ADTS): without it a
        # non-owner reader gets no value at all. Request owner + group + DACL.
        sd_flags_control = ("1.2.840.113556.1.4.801", False, b"\x30\x03\x02\x01\x07")
        connection.search(base, "(objectClass=*)", search_scope=BASE, attributes=["nTSecurityDescriptor"], controls=[sd_flags_control])
        if not connection.entries:
            result["error"] = f"no CA object at {base} (LDAP result: {connection.result})"
            return result
        raw = _raw_attribute(connection.entries[0], "nTSecurityDescriptor")
        if raw is None:
            result["error"] = "nTSecurityDescriptor returned no value (permission or LDAP control issue)"
            return result
        result["data"] = bytes(raw)
        return result
    except Exception as exc:  # pragma: no cover - live only
        result["error"] = f"AD security descriptor read failed: {exc}"
        return result
    finally:
        try:
            connection.unbind()
        except Exception:
            pass


def resolve_sids(dc_ip: str, username: str, password: str | None, sids: list[str]) -> dict:
    """Best-effort SID -> sAMAccountName resolution over LDAP."""
    wanted = [sid for sid in sids if sid and not well_known_name(sid)]
    if not wanted:
        return {}
    try:
        from ldap3 import SUBTREE

        server, connection = connect_ldap(dc_ip, username, password)
    except Exception:  # pragma: no cover - live only
        return {}
    resolved: dict[str, str] = {}
    try:
        _config_nc, default_nc = naming_contexts(server, connection)
        if not default_nc:
            return {}
        for sid in dict.fromkeys(wanted):
            filter_value = _sid_filter(sid)
            if not filter_value:
                continue
            try:
                connection.search(default_nc, f"(objectSid={filter_value})", search_scope=SUBTREE, attributes=["sAMAccountName", "name"])
            except Exception:
                continue
            if not connection.entries:
                continue
            entry = connection.entries[0]
            sam = _value_of(entry, "sAMAccountName")
            name = _value_of(entry, "name")
            resolved[sid] = sam or name or sid
    finally:
        try:
            connection.unbind()
        except Exception:
            pass
    return resolved


def _sid_filter(sid: str) -> str | None:
    parts = sid.split("-")
    if len(parts) < 3 or parts[0].upper() != "S":
        return None
    try:
        revision = int(parts[1])
        authority = int(parts[2])
        sub_authorities = [int(part) for part in parts[3:]]
    except ValueError:
        return None
    if not 0 <= revision <= 255 or not 0 <= authority < (1 << 48):
        return None
    raw = bytes([revision, len(sub_authorities)]) + authority.to_bytes(6, "big")
    for value in sub_authorities:
        raw += value.to_bytes(4, "little")
    return "".join(f"\\{byte:02x}" for byte in raw)


def _raw_attribute(entry, name: str):
    # ldap3 2.9 renamed Entry.raw_attributes to entry_raw_attributes; support
    # both spellings so the live collector works on any build.
    attributes = None
    for attr in ("entry_raw_attributes", "raw_attributes"):
        try:
            attributes = getattr(entry, attr, None)
        except Exception:
            attributes = None
        if attributes:
            break
    attributes = attributes or {}
    for key, value in attributes.items():
        if key.casefold() == name.casefold():
            if isinstance(value, (list, tuple)):
                return value[0] if value else None
            return value
    return None


def _value_of(entry, name: str):
    try:
        value = entry[name].value
    except Exception:
        return None
    if isinstance(value, (list, tuple)):
        return value[0] if value else None
    return value


def _escape_dn(value: str) -> str:
    out = []
    for char in value:
        if char in ',+"\\<>;':
            out.append("\\" + char)
        else:
            out.append(char)
    return "".join(out)


__all__ = [
    "connect_ldap",
    "load_ad_sd",
    "load_bytes",
    "load_registry_blob",
    "load_sid_map",
    "parse_hex_blob",
    "read_ad_security",
    "read_registry_security",
    "resolve_sids",
    "well_known_name",
]
