"""CA-side configuration over the remote registry (impacket rrp).

Reads what LDAP cannot see: the policy EditFlags mask, InterfaceFlags, the two
DisableExtensionList locations, AuditFilter, CRLFlags and the registry copy of
the CA security descriptor. Anything the account is not allowed to read is
reported as missing rather than defaulted.
"""

from __future__ import annotations

from .sd import binary_sd_to_sddl

CERTSVC = r"SYSTEM\CurrentControlSet\Services\CertSvc\Configuration"
DEFAULT_POLICY = r"PolicyModules\CertificateAuthority_MicrosoftDefault.Policy"

# value name -> config key
VALUE_MAP = {
    "EditFlags": "edit_flags",
    "InterfaceFlags": "interface_flags",
    "AuditFilter": "audit_filter",
    "CRLFlags": "crl_flags",
    "CSP": "csp",
    "DisableExtensionList": "disable_extension_list_policy",
    "Security": "security_raw",
    "KRA": "kra",
}


def collect_ca_registry(host: str, username: str, password: str | None = None) -> dict:
    state = {
        "status": "failed",
        "host": host,
        "source": "rrp",
        "ca_name": None,
        "config": {},
        "errors": [],
    }
    try:
        from impacket.dcerpc.v5 import rrp, transport
    except Exception as exc:  # pragma: no cover
        state["errors"].append(f"impacket not available: {exc}")
        return state

    binding = rf"ncacn_np:{host}[\pipe\winreg]"
    try:
        rpc_transport = transport.DCERPCTransportFactory(binding)
        rpc_transport.set_credentials(username, password or "", "")
        dce = rpc_transport.get_dce_rpc()
        dce.connect()
        dce.bind(rrp.MSRPC_UUID_RRP)
    except Exception as exc:
        state["errors"].append(f"registry RPC failed: {exc}")
        state["status"] = "unreachable"
        return state

    try:
        hklm = rrp.hOpenLocalMachine(dce)["phKey"]
        certsvc = _open(dce, hklm, CERTSVC)
        names = _enum_subkeys(dce, certsvc)
        ca_name = names[0] if names else None
        state["ca_name"] = ca_name
        state["ca_names"] = names
        if not ca_name:
            state["status"] = "partial"
            state["errors"].append("no CA subkey under CertSvc\\Configuration")
            return state

        base = f"{CERTSVC}\\{ca_name}"
        policy = f"{base}\\{DEFAULT_POLICY}"
        ca_root = _open(dce, hklm, base)
        policy_root = _open(dce, hklm, policy)

        config: dict = {}

        _put(config, "edit_flags", _dword(dce, policy_root, "EditFlags"))
        _put(config, "interface_flags", _dword(dce, ca_root, "InterfaceFlags"))
        _put(config, "audit_filter", _dword(dce, ca_root, "AuditFilter"))
        _put(config, "crl_flags", _dword(dce, ca_root, "CRLFlags"))
        _put(config, "csp", _string(dce, ca_root, "CSP"))
        _put(config, "disable_extension_list_module", _multi_sz(dce, policy_root, "DisableExtensionList"))
        _put(config, "disable_extension_list_policy", _multi_sz(dce, ca_root, "DisableExtensionList"))

        security = _binary(dce, ca_root, "Security")
        if security:
            config["security_raw"] = security.hex()
            sddl = binary_sd_to_sddl(security)
            if sddl:
                config["security"] = sddl
                state["security_decoded"] = True

        state["config"] = config
        state["status"] = "ok" if config.get("edit_flags") is not None else "partial"
    except Exception as exc:  # pragma: no cover - live CA dependent
        state["errors"].append(f"CA config read failed: {exc}")
        state["status"] = "partial"
    finally:
        try:
            dce.disconnect()
        except Exception:
            pass
    return state


# --------------------------------------------------------------------------
# rrp helpers
# --------------------------------------------------------------------------


def _open(dce, root, path):
    from impacket.dcerpc.v5 import rrp

    try:
        return rrp.hBaseRegOpenKey(dce, root, path, samDesired=rrp.MAXIMUM_ALLOWED)["phkResult"]
    except Exception:
        return rrp.hBaseRegOpenKey(dce, root, path)["phkResult"]


def _enum_subkeys(dce, key) -> list[str]:
    from impacket.dcerpc.v5 import rrp

    names: list[str] = []
    index = 0
    while True:
        try:
            response = rrp.hBaseRegEnumKey(dce, key, index)
        except Exception:
            break
        name = response["lpNameOut"].rstrip("\x00")
        if not name:
            break
        names.append(name)
        index += 1
    return names


def _value(dce, key, name):
    from impacket.dcerpc.v5 import rrp

    try:
        response = rrp.hBaseRegQueryValue(dce, key, name)
    except Exception:
        return None, None
    return response["lpType"], response["lpData"]


def _dword(dce, key, name):
    value_type, data = _value(dce, key, name)
    if value_type is None:
        return None
    try:
        return int(data)
    except Exception:
        return None


def _string(dce, key, name):
    value_type, data = _value(dce, key, name)
    if value_type is None:
        return None
    if isinstance(data, bytes):
        return data.decode("utf-16-le", errors="ignore").rstrip("\x00")
    return str(data)


def _multi_sz(dce, key, name) -> list[str] | None:
    value_type, data = _value(dce, key, name)
    if value_type is None:
        return None
    if isinstance(data, bytes):
        text = data.decode("utf-16-le", errors="ignore")
    else:
        text = str(data)
    return [part for part in text.split("\x00") if part.strip()]


def _binary(dce, key, name):
    value_type, data = _value(dce, key, name)
    if value_type is None:
        return None
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    try:
        return bytes.fromhex(str(data))
    except Exception:
        return None


def _put(config: dict, key: str, value) -> None:
    if value is not None:
        config[key] = value
