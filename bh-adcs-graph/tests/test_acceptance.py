"""The three acceptance checks from the T2 spec, offline."""

from __future__ import annotations

import copy

from conftest import (
    ALICE_SID,
    CA_NAME,
    DOMAIN_USERS_SID,
    ace,
    build_doc,
    container,
    edge_tuples,
    edges_of,
    enterprise_ca,
    minimal_doc,
    ntauth,
    node_by_name,
    template,
)

from bh_adcs_graph import constants as C


def _alice_template(flags: int) -> dict:
    return template(
        name="ESC4-Template",
        flags=flags,
        name_flags=0x1,
        aces=[ace(ALICE_SID, "alice", 0x100, C.ENROLL_GUID)],
    )


def test_alice_issues_ca_when_flags_0x80_and_gone_at_zero():
    doc = minimal_doc(templates=[_alice_template(0x80)])
    result = build_doc(doc)
    esc4 = node_by_name(result, "ESC4-Template")
    assert (ALICE_SID, esc4.id) in edge_tuples(result, C.EDGE_ISSUES_CA)

    doc = minimal_doc(templates=[_alice_template(0x0)])
    result = build_doc(doc)
    esc4 = node_by_name(result, "ESC4-Template")
    assert esc4.id not in {end for _, end in edge_tuples(result, C.EDGE_ISSUES_CA)}
    assert edges_of(result, C.EDGE_ISSUES_CA) == []


def test_adcs_esc5_for_generic_all_on_ntauth():
    doc = minimal_doc(
        containers=[container("NTAuthCertificates", [ace(ALICE_SID, "alice", C.RIGHT_GENERIC_ALL)])],
        ntauth_entries=[ntauth([ace(ALICE_SID, "alice", C.RIGHT_GENERIC_ALL)])],
    )
    result = build_doc(doc)
    (edge,) = edges_of(result, C.EDGE_ESC5)
    assert edge.start == ALICE_SID
    assert result.graph.kind_by_id[edge.end] == C.KIND_NTAUTH_STORE
    assert edge.properties["rights"] == ["generic_all"]

    # Without the ACE there is no edge.
    doc = minimal_doc(
        containers=[container("NTAuthCertificates", [])],
        ntauth_entries=[ntauth([])],
    )
    assert edges_of(build_doc(doc), C.EDGE_ESC5) == []


def test_esc17_matches_the_certipy_condition():
    # Certipy ESC17: ENROLLEE_SUPPLIES_SUBJECT plus Server Authentication.
    doc = minimal_doc(
        templates=[
            template(
                name="ESC17-Web",
                name_flags=0x1,
                eku=[C.EKU_SERVER_AUTH],
                application_policies=[C.EKU_SERVER_AUTH],
                aces=[ace(ALICE_SID, "alice", 0x100, C.ENROLL_GUID)],
            ),
            template(
                name="ESC17-NoSan",
                name_flags=0,
                eku=[C.EKU_SERVER_AUTH],
                application_policies=[C.EKU_SERVER_AUTH],
                aces=[ace(ALICE_SID, "alice", 0x100, C.ENROLL_GUID)],
            ),
        ]
    )
    result = build_doc(doc)
    (edge,) = edges_of(result, C.EDGE_ESC17)
    assert edge.end == node_by_name(result, "ESC17-Web").id
    assert edge.properties["name_flags"] == 0x1


def test_dirty_fixture_acceptance_shape(dirty):
    """Domain Users behaves like alice in the committed dirty fixture."""
    result = build_doc(copy.deepcopy(dirty))
    esc4 = node_by_name(result, "ESC4-Template")
    assert (DOMAIN_USERS_SID, esc4.id) in edge_tuples(result, C.EDGE_ISSUES_CA)
    assert (DOMAIN_USERS_SID, esc4.id) in edge_tuples(result, C.EDGE_UNREVOCABLE)

    modified = copy.deepcopy(dirty)
    for entry in modified["templates"]:
        if entry["name"] == "ESC4-Template":
            entry["flags"] = 0
    result = build_doc(modified)
    esc4 = node_by_name(result, "ESC4-Template")
    assert esc4.id not in {end for _, end in edge_tuples(result, C.EDGE_ISSUES_CA)}


def test_synthetic_ids_are_stable(dirty):
    first = build_doc(copy.deepcopy(dirty))
    second = build_doc(copy.deepcopy(dirty))
    assert {n.id for n in first.graph.nodes} == {n.id for n in second.graph.nodes}
    assert {(e.kind, e.start, e.end) for e in first.graph.edges} == {
        (e.kind, e.start, e.end) for e in second.graph.edges
    }
