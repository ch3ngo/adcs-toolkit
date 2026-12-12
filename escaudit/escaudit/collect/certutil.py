"""Parse saved ``certutil -getreg`` output when RPC is unavailable.

Accepted lines::

    HKEY_LOCAL_MACHINE\\...\\PolicyModules\\...\\EditFlags:
      EditFlags REG_DWORD = 40000 (262144)
      DisableExtensionList REG_MULTI_SZ = 1.3.6.1.4.1.311.25.2
      Security REG_BINARY = 0100049c...

The parser keeps the key path so the two DisableExtensionList locations stay
distinguishable, which is the whole point of H10.
"""

from __future__ import annotations

import re

from .sd import binary_sd_to_sddl

_DWORD_RE = re.compile(r"^\s*(?P<name>\S+)\s+REG_DWORD\s*=\s*(?P<hex>[0-9a-fA-F]+)\s*(?:\((?P<dec>\d+)\))?")
_MULTI_RE = re.compile(r"^\s*(?P<name>\S+)\s+REG_MULTI_SZ\s*=\s*(?P<value>.*)$")
_SZ_RE = re.compile(r"^\s*(?P<name>\S+)\s+REG_SZ\s*=\s*(?P<value>.*)$")
_BINARY_RE = re.compile(r"^\s*(?P<name>\S+)\s+REG_BINARY\s*=\s*(?P<value>.*)$")
_KEY_RE = re.compile(r"^(?P<key>HKEY_[^:]+):\s*$")


def parse_certutil_dump(text: str) -> dict:
    """Return {key_path: {value_name: (type, value)}}."""
    blocks: dict[str, dict] = {}
    current_key = ""
    for line in text.splitlines():
        key_match = _KEY_RE.match(line.strip())
        if key_match:
            current_key = key_match.group("key")
            blocks.setdefault(current_key, {})
            continue
        if not current_key:
            continue
        match = _DWORD_RE.match(line)
        if match:
            value = int(match.group("dec")) if match.group("dec") else int(match.group("hex"), 16)
            blocks[current_key][match.group("name")] = ("REG_DWORD", value)
            continue
        match = _MULTI_RE.match(line)
        if match:
            values = [p for p in re.split(r"[\s,]+", match.group("value").strip()) if p]
            blocks[current_key][match.group("name")] = ("REG_MULTI_SZ", values)
            continue
        match = _SZ_RE.match(line)
        if match:
            blocks[current_key][match.group("name")] = ("REG_SZ", match.group("value").strip())
            continue
        match = _BINARY_RE.match(line)
        if match:
            blocks[current_key][match.group("name")] = ("REG_BINARY", match.group("value").strip())
    return blocks


def collect_certutil_dump(path: str) -> dict:
    state = {"status": "failed", "source": "certutil-dump", "path": path, "config": {}, "errors": []}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError as exc:
        state["errors"].append(str(exc))
        return state

    blocks = parse_certutil_dump(text)
    if not blocks:
        state["errors"].append("no certutil key blocks recognised")
        return state

    ca_names = []
    for key in blocks:
        match = re.search(r"\\Configuration\\([^\\]+)", key)
        if match:
            ca_names.append(match.group(1))
    state["ca_name"] = ca_names[0] if ca_names else None

    config: dict = {}
    for key, values in blocks.items():
        in_module = "PolicyModules" in key
        for name, (value_type, value) in values.items():
            lower = name.casefold()
            if lower == "editflags" and value_type == "REG_DWORD":
                config["edit_flags"] = value
            elif lower == "interfaceflags" and value_type == "REG_DWORD":
                config["interface_flags"] = value
            elif lower == "auditfilter" and value_type == "REG_DWORD":
                config["audit_filter"] = value
            elif lower == "crlflags" and value_type == "REG_DWORD":
                config["crl_flags"] = value
            elif lower == "csp" and value_type == "REG_SZ":
                config["csp"] = value
            elif lower == "disableextensionlist" and value_type == "REG_MULTI_SZ":
                bucket = (
                    "disable_extension_list_module" if in_module else "disable_extension_list_policy"
                )
                config.setdefault(bucket, []).extend(value)
            elif lower == "security" and value_type == "REG_BINARY":
                config["security_raw"] = value
                sddl = binary_sd_to_sddl(value)
                if sddl:
                    config["security"] = sddl

    state["config"] = config
    state["status"] = "ok" if config.get("edit_flags") is not None else "partial"
    return state
