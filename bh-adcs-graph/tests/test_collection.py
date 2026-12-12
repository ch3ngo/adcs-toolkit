"""Collection zip parsing and objectid reuse."""

from __future__ import annotations

import json
import zipfile

from conftest import ALICE_SID, CA_NAME, build_doc, edge_tuples, minimal_doc, template

from bh_adcs_graph import constants as C
from bh_adcs_graph.collection import ObjectIndex

TEMPLATE_GUID = "{11111111-1111-1111-1111-111111111111}"
CA_GUID = "{22222222-2222-2222-2222-222222222222}"
NTAUTH_GUID = "{33333333-3333-3333-3333-333333333333}"
COMPUTER_SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"


def _write_zip(path, payload) -> str:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("certservices.json", json.dumps(payload))
    return str(path)


def _sharphound_payload() -> dict:
    return {
        "data": [
            {
                "Kind": "CertTemplate",
                "ObjectIdentifier": TEMPLATE_GUID,
                "Props": {
                    "name": "ESC17-Web",
                    "distinguishedname": "CN=ESC17-Web,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local",
                },
            },
            {
                "Kind": "EnterpriseCA",
                "ObjectIdentifier": CA_GUID,
                "Props": {"name": CA_NAME, "dnshostname": "CA01.lab.local"},
            },
            {
                "Kind": "NTAuthStore",
                "ObjectIdentifier": NTAUTH_GUID,
                "Props": {"name": "NTAuthCertificates"},
            },
            {
                "Kind": "Computer",
                "ObjectIdentifier": COMPUTER_SID,
                "Props": {
                    "name": "CA01.lab.local",
                    "dnshostname": "CA01.lab.local",
                    "distinguishedname": "CN=CA01,OU=Servers,DC=lab,DC=local",
                },
                "Aces": [
                    {"PrincipalSID": ALICE_SID, "RightName": "GenericAll", "PrincipalType": "User"}
                ],
            },
        ]
    }


def test_zip_index_reads_sharphound_shapes(tmp_path):
    index = ObjectIndex.from_zip(_write_zip(tmp_path / "certservices.zip", _sharphound_payload()))
    assert index.resolve(C.KIND_CERT_TEMPLATE, "ESC17-Web") == TEMPLATE_GUID
    assert index.resolve(C.KIND_ENTERPRISE_CA, CA_NAME) == CA_GUID
    assert index.resolve(C.KIND_NTAUTH_STORE, "NTAuthCertificates") == NTAUTH_GUID
    assert index.resolve(C.KIND_COMPUTER, "CA01.lab.local") == COMPUTER_SID
    assert index.kind_of(TEMPLATE_GUID) == C.KIND_CERT_TEMPLATE


def test_zip_ids_are_reused_in_the_payload(tmp_path):
    index = ObjectIndex.from_zip(_write_zip(tmp_path / "certservices.zip", _sharphound_payload()))
    doc = minimal_doc(
        templates=[template(name="ESC17-Web", name_flags=0x1)],
        ntauth_entries=[
            {
                "name": "NTAuthCertificates",
                "dn": "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local",
                "certificate_count": 1,
                "aces": [],
            }
        ],
    )
    result = build_doc(doc)
    # Without the index every id is synthetic.
    assert all(node.id.startswith("adcs-") for node in result.graph.nodes)

    from bh_adcs_graph.edges import BuildOptions, build

    result = build(doc, index=index, options=BuildOptions())
    ids = {node.id for node in result.graph.nodes}
    assert TEMPLATE_GUID in ids
    assert CA_GUID in ids
    assert NTAUTH_GUID in ids
    assert TEMPLATE_GUID in {end for _, end in edge_tuples(result, C.EDGE_ESC17)}
    assert CA_GUID in {node.id for node in result.graph.nodes if node.kinds == [C.KIND_ENTERPRISE_CA]}
    # Guard: the CA host computer is an ADCSESC5 target when its ACL grants control.
    assert (ALICE_SID, COMPUTER_SID) in edge_tuples(result, C.EDGE_ESC5)


def test_drop_declared_bh_nodes(tmp_path):
    index = ObjectIndex.from_zip(_write_zip(tmp_path / "certservices.zip", _sharphound_payload()))
    doc = minimal_doc(templates=[template(name="ESC17-Web", name_flags=0x1)])
    from bh_adcs_graph.edges import BuildOptions, build

    result = build(doc, index=index, options=BuildOptions(declare_bh_nodes=False))
    ids = {node.id for node in result.graph.nodes}
    assert TEMPLATE_GUID not in ids
    assert CA_GUID not in ids


def test_opengraph_shaped_export_is_accepted(tmp_path):
    payload = {
        "graph": {
            "nodes": [
                {
                    "id": TEMPLATE_GUID,
                    "kinds": ["CertTemplate"],
                    "properties": {"name": "ESC17-Web"},
                }
            ],
            "edges": [],
        }
    }
    index = ObjectIndex.from_zip(_write_zip(tmp_path / "og.zip", payload))
    assert index.resolve(C.KIND_CERT_TEMPLATE, "ESC17-Web") == TEMPLATE_GUID


def test_unreadable_entry_warns(tmp_path):
    path = tmp_path / "broken.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("broken.json", "{not json")
    index = ObjectIndex.from_zip(path)
    assert index.warnings
    assert index.objects == {}
