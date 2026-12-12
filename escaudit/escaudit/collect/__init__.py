"""Collector package: LDAP, CA registry and certutil fallback.

Heavy dependencies (ldap3, impacket) are imported inside the functions so
``analyze`` and ``diff`` work on a machine without them.
"""

from __future__ import annotations

from datetime import datetime, timezone

from .. import SCHEMA_VERSION, __version__


def build_document(
    dc_ip: str,
    username: str,
    password: str | None,
    kerberos: bool = False,
    domain: str | None = None,
    ca_host: str | None = None,
    certutil_dump: str | None = None,
    principals: list[str] | None = None,
    collect_registry: bool = True,
) -> dict:
    from .ldap import collect_ldap

    document: dict = {
        "schema_version": SCHEMA_VERSION,
        "tool": "escaudit",
        "tool_version": __version__,
        "kind": "collection",
        "collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "domain": None,
        "forest": None,
        "collection": {},
        "low_priv_principals": list(principals or []),
        "low_priv_inferred": True,
        "templates": [],
        "cas": [],
        "enrollment_services": [],
        "containers": [],
        "oid_objects": [],
        "kra_objects": [],
        "ntauth": [],
        "dc_config": {},
    }

    ldap_state = collect_ldap(
        document=document,
        dc_ip=dc_ip,
        username=username,
        password=password,
        kerberos=kerberos,
        domain=domain,
    )
    document["collection"]["ldap"] = ldap_state

    ca_config_state: dict | None = None
    if collect_registry and ca_host:
        from .registry import collect_ca_registry

        ca_config_state = collect_ca_registry(host=ca_host, username=username, password=password)
        document["collection"]["ca_registry"] = ca_config_state

    if certutil_dump:
        from .certutil import collect_certutil_dump

        dump_state = collect_certutil_dump(path=certutil_dump)
        document["collection"]["certutil_dump"] = dump_state
        if ca_config_state is None:
            ca_config_state = dump_state

    if ca_config_state and ca_config_state.get("status") in ("ok", "partial"):
        _merge_ca_config(document, ca_config_state)

    return document


def _merge_ca_config(document: dict, state: dict) -> None:
    """Attach the CA-side config block to the matching CA entry."""
    ca_name = state.get("ca_name")
    target = None
    for ca in document.get("cas") or []:
        if ca_name and str(ca.get("name", "")).casefold() == str(ca_name).casefold():
            target = ca
            break
    if target is None and len(document.get("cas") or []) == 1:
        target = document["cas"][0]
    if target is None:
        document.setdefault("ca_config_orphan", []).append(state)
        return
    target["config"] = state.get("config") or {}
    target["config_source"] = state.get("source")
