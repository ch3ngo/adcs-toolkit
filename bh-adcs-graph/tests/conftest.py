"""Shared fixtures and builders.

The dirty and clean documents are copies of escaudit/tests/fixtures/
(01/12/2026); the minimal builders below keep rule tests independent of them.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from bh_adcs_graph.edges import BuildOptions, BuildResult, build

FIXTURES = Path(__file__).parent / "fixtures"
ALICE_SID = "S-1-5-21-1111111111-2222222222-3333333333-1105"
DOMAIN_USERS_SID = "S-1-5-21-1111111111-2222222222-3333333333-513"
DOMAIN_ADMINS_SID = "S-1-5-21-1111111111-2222222222-3333333333-512"
AUTHENTICATED_USERS_SID = "S-1-5-11"
CA_NAME = "LAB-CA01-CA"


def load_fixture(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.fixture()
def dirty() -> dict[str, Any]:
    return copy.deepcopy(load_fixture("dirty_ca.json"))


@pytest.fixture()
def clean() -> dict[str, Any]:
    return copy.deepcopy(load_fixture("clean_ca.json"))


def build_doc(doc: dict[str, Any], **options) -> BuildResult:
    return build(doc, options=BuildOptions(**options))


def edges_of(result: BuildResult, kind: str) -> list:
    return [edge for edge in result.graph.edges if edge.kind == kind]


def edge_tuples(result: BuildResult, kind: str) -> set[tuple[str, str]]:
    return {(edge.start, edge.end) for edge in edges_of(result, kind)}


def node_by_name(result: BuildResult, name: str):
    for node in result.graph.nodes:
        if str(node.properties.get("name", "")).upper() == name.upper():
            return node
    return None


def ace(sid: str, name: str, mask: int, object_type: str | None = None) -> dict[str, Any]:
    return {
        "type": "allow",
        "trustee": name,
        "trustee_sid": sid,
        "mask": mask,
        "object_type": object_type,
    }


def template(name: str = "ESC17-Web", **overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "name": name,
        "dn": f"CN={name},CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local",
        "display_name": name,
        "revision": 1,
        "schema_version": 4,
        "flags": 0,
        "enrollment_flags": 0,
        "name_flags": 0,
        "private_key_flags": 0,
        "ra_signature": 0,
        "eku": ["1.3.6.1.5.5.7.3.1"],
        "application_policies": ["1.3.6.1.5.5.7.3.1"],
        "ra_application_policies": [],
        "certificate_policy": [],
        "critical_extensions": ["2.5.29.15"],
        "published_on": [CA_NAME],
        "security_descriptor": None,
        "aces": [ace(ALICE_SID, "alice", 0x100, "0e10c968-78fb-11d2-90d4-00c04f79dc55")],
    }
    base.update(overrides)
    return base


def enterprise_ca(name: str = CA_NAME, **overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "name": name,
        "dn": f"CN={name},CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local",
        "dns_host_name": "CA01.lab.local",
        "certificate_templates": [],
        "ca_certificate": {
            "present": True,
            "subject": f"CN={name},DC=lab,DC=local",
            "issuer": f"CN={name},DC=lab,DC=local",
            "basic_constraints_ca": True,
            "path_length": 0,
        },
        "security_descriptor": None,
        "aces": [],
        "config": {"source": "rrp", "edit_flags": 4, "interface_flags": 512},
    }
    base.update(overrides)
    return base


def container(label: str, aces: list[dict[str, Any]]) -> dict[str, Any]:
    return {"name": label, "aces": aces}


def ntauth(aces: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "name": "NTAuthCertificates",
        "dn": "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local",
        "certificate_count": 1,
        "aces": aces,
    }


def minimal_doc(
    *,
    templates: list[dict[str, Any]] | None = None,
    cas: list[dict[str, Any]] | None = None,
    containers: list[dict[str, Any]] | None = None,
    ntauth_entries: list[dict[str, Any]] | None = None,
    enrollment_services: list[dict[str, Any]] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema_version": "1.0",
        "tool": "escaudit",
        "tool_version": "0.1.0",
        "kind": "collection",
        "collected_at": "2026-11-30T12:00:00Z",
        "domain": "lab.local",
        "forest": "lab.local",
        "configuration_nc": "CN=Configuration,DC=lab,DC=local",
        "templates": templates or [],
        "cas": cas or [enterprise_ca()],
        "enrollment_services": enrollment_services or [],
        "containers": containers or [],
        "oid_objects": [],
        "kra_objects": [],
        "ntauth": ntauth_entries or [],
        "dc_config": {},
        "low_priv_principals": [],
    }
    doc.update(extra)
    return doc
