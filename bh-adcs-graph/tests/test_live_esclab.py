"""ADCSESC5 triage against the trimmed real lab.local collection (03/12/2026).

The live run emitted 52 ADCSESC5 edges. All of them came from read-only ACEs
decoded with the wrong WriteProperty bit (0x10 is DS_READ_PROPERTY; 0x20 is
DS_WRITE_PROPERTY), plus the CA's own machine account, Cert Publishers and
CREATOR OWNER/SELF. This file pins the three real write paths and the filters
that remove the rest.
"""

from __future__ import annotations

import json
from pathlib import Path

from bh_adcs_graph import acl
from bh_adcs_graph import constants as C
from bh_adcs_graph.collection import CollectionObject, ObjectIndex
from bh_adcs_graph.edges import build

from conftest import ace, build_doc, container, minimal_doc

FIXTURE = Path(__file__).parent / "fixtures" / "live_esclab.json"

# Real SIDs from lab.local.
ALICE = "S-1-5-21-1111111111-2222222222-3333333333-1103"
BOB = "S-1-5-21-1111111111-2222222222-3333333333-1104"
CAROL = "S-1-5-21-1111111111-2222222222-3333333333-1105"
CA01_MACHINE = "S-1-5-21-1111111111-2222222222-3333333333-1106"
CERT_PUBLISHERS = "S-1-5-21-1111111111-2222222222-3333333333-517"
AUTHENTICATED_USERS = "S-1-5-11"

CACERTIFICATE = "bf967932-0de6-11d0-a285-00aa003049e2"
CERTIFICATE_TEMPLATES = "2a39c5b1-8960-11d1-aebc-0000f80367c1"
PKI_TEMPLATE_CLASS = "e5209ca2-3bba-11d2-90cc-00c04fd91ab1"


def live() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def esc5(result) -> list:
    return [edge for edge in result.graph.edges if edge.kind == C.EDGE_ESC5]


def test_live_esc5_is_exactly_the_three_real_write_paths():
    result = build(live())
    edges = esc5(result)
    pairs = {(edge.start, edge.end) for edge in edges}
    by_target = {
        str(node.properties.get("name")): node.id
        for node in result.graph.nodes
        if node.properties.get("name")
    }
    assert pairs == {
        (BOB, by_target["NTAuthCertificates"]),
        (CAROL, by_target["LAB-CA01-CA"]),
        (CAROL, by_target["Certificate Templates"]),
    }
    assert len(edges) == 3


def test_live_esc5_rights_are_the_real_grants():
    rights = {tuple(edge.properties["rights"]) for edge in esc5(build(live()))}
    assert rights == {
        (f"write_property:{CACERTIFICATE}",),
        (f"write_property:{CERTIFICATE_TEMPLATES}",),
        ("create_child",),
    }


def test_live_esc5_has_no_read_only_sources():
    edges = esc5(build(live()))
    assert AUTHENTICATED_USERS not in {edge.start for edge in edges}
    assert all(edge.properties["rights"] for edge in edges)


def test_live_esc5_excludes_ca_machine_and_cert_publishers():
    starts = {edge.start for edge in esc5(build(live()))}
    assert CA01_MACHINE not in starts
    assert CERT_PUBLISHERS not in starts


def test_read_property_is_not_write_property():
    # 0x20094 is read-only: DS_READ_PROPERTY | READ_CONTROL | LIST_CHILD | LIST_OBJECT.
    aces = [ace(AUTHENTICATED_USERS, "Authenticated Users", 0x20094)]
    granted, rights = acl.grants_control(aces, AUTHENTICATED_USERS)
    assert granted is False
    assert rights == []


def test_write_property_0x20_is_control():
    aces = [ace(BOB, "bob", 0x20, CACERTIFICATE)]
    granted, rights = acl.grants_control(aces, BOB)
    assert granted is True
    assert rights == [f"write_property:{CACERTIFICATE}"]


def test_scoped_write_to_a_non_pki_attribute_is_not_esc5():
    aces = [ace(ALICE, "alice", 0x20, "bf967961-0de6-11d0-a285-00aa003049e2")]  # mail
    granted, rights = acl.grants_control(aces, ALICE)
    assert granted is False
    assert rights == []


def test_unscoped_write_property_is_control():
    aces = [ace(ALICE, "alice", 0x20)]
    granted, rights = acl.grants_control(aces, ALICE)
    assert granted is True
    assert rights == ["write_property"]


def test_creator_owner_and_self_are_noise():
    for sid, name in (("S-1-3-0", "CREATOR OWNER"), ("S-1-5-10", "SELF"), ("S-1-3-1", "CREATOR GROUP")):
        assert acl.is_noise_principal(sid, name) is True
    assert acl.is_noise_principal(BOB, "bob") is False


def test_container_grant_to_creator_owner_produces_no_edge():
    doc = minimal_doc(
        containers=[container("Certificate Templates", [ace("S-1-3-0", "CREATOR OWNER", 0x10000000)])]
    )
    assert esc5(build_doc(doc)) == []


def test_inherited_aces_are_ignored():
    inherited = ace(BOB, "bob", 0x20, CACERTIFICATE)
    inherited["inherited"] = True
    doc = minimal_doc(containers=[container("Certificate Templates", [inherited])])
    assert esc5(build_doc(doc)) == []


def test_template_labelled_as_a_container_is_not_used():
    child = container("Certificate Templates", [ace(ALICE, "alice", 0x10000000)])
    child["dn"] = (
        "CN=ESC4-Writable,CN=Certificate Templates,CN=Public Key Services,"
        "CN=Services,CN=Configuration,DC=lab,DC=local"
    )
    assert esc5(build_doc(minimal_doc(containers=[child]))) == []


def test_explicit_ace_with_the_same_grant_still_fires():
    doc = minimal_doc(
        containers=[container("Certificate Templates", [ace(BOB, "bob", 0x20, CACERTIFICATE)])]
    )
    result = build_doc(doc)
    (edge,) = esc5(result)
    assert edge.start == BOB


def test_ca_host_computer_generic_all_from_the_index():
    # alice GenericAll on CN=CA01,CN=Computers is a computer-object ACE, not
    # part of the escaudit collection. It arrives through the BloodHound
    # ObjectIndex (--collection-zip on the live tool).
    index = ObjectIndex()
    index.add(
        CollectionObject(
            object_id=CA01_MACHINE,
            kind=C.KIND_COMPUTER,
            name="CA01.lab.local",
            dn="CN=CA01,CN=Computers,DC=lab,DC=local",
            aces=[
                {"PrincipalSID": ALICE, "RightName": "GenericAll"},
                {"PrincipalSID": CA01_MACHINE, "RightName": "GenericAll"},
            ],
            rights_by_sid={ALICE: {"GenericAll"}, CA01_MACHINE: {"GenericAll"}},
        )
    )
    result = build(live(), index=index)
    to_computer = [edge for edge in esc5(result) if edge.end == CA01_MACHINE]
    assert [(edge.start) for edge in to_computer] == [ALICE]
    assert "CA host computer" in to_computer[0].properties["evidence"]
    # The CA's own machine account is the host, not an attacker.
    assert all(edge.start != CA01_MACHINE for edge in esc5(result))
