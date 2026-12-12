"""Rule-level tests against the escaudit dirty and clean fixtures."""

from __future__ import annotations

from conftest import (
    ALICE_SID,
    AUTHENTICATED_USERS_SID,
    CA_NAME,
    DOMAIN_ADMINS_SID,
    DOMAIN_USERS_SID,
    ace,
    build_doc,
    container,
    edge_tuples,
    edges_of,
    enterprise_ca,
    minimal_doc,
    node_by_name,
    template,
)

from bh_adcs_graph import constants as C


def test_dirty_fixture_edges(dirty):
    result = build_doc(dirty)
    kinds = {edge.kind for edge in result.graph.edges}
    assert C.EDGE_ISSUES_CA in kinds
    assert C.EDGE_UNREVOCABLE in kinds
    assert C.EDGE_WEAK_CA_CONFIG in kinds
    # ESC4-Template: flags 0x1080, name_flags 1, serverAuth, Domain Users GenericAll.
    assert C.EDGE_ESC17 in kinds
    # No Any Purpose / no-EKU template in the fixture, and containers only
    # grant READ_CONTROL to a low-privileged principal.
    assert C.EDGE_ESC2 not in kinds
    assert C.EDGE_ESC5 not in kinds


def test_dirty_issues_ca_targets_esc4(dirty):
    result = build_doc(dirty)
    esc4 = node_by_name(result, "ESC4-Template")
    assert esc4 is not None
    assert (DOMAIN_USERS_SID, esc4.id) in edge_tuples(result, C.EDGE_ISSUES_CA)


def test_dirty_unrevocable_carries_flags(dirty):
    result = build_doc(dirty)
    (edge,) = edges_of(result, C.EDGE_UNREVOCABLE)
    assert edge.properties["flags"] == 0x1080
    assert edge.properties["ca"] == CA_NAME
    assert "DONOTPERSISTINDB" in edge.properties["evidence"]


def test_clean_fixture_has_zero_edges(clean):
    result = build_doc(clean)
    assert result.graph.edges == []
    # Nodes are still declared: the estate is clean, not empty.
    assert node_by_name(result, "User") is not None
    assert node_by_name(result, "WebServer") is not None


def test_high_priv_principals_are_not_sources(dirty):
    result = build_doc(dirty)
    for edge in result.graph.edges:
        assert edge.start != DOMAIN_ADMINS_SID
    assert all(edge.start != AUTHENTICATED_USERS_SID or edge.kind != C.EDGE_ISSUES_CA for edge in result.graph.edges)


def test_include_high_priv_option_adds_domain_admins():
    doc = minimal_doc(
        templates=[
            template(
                name="ESC4-Template",
                flags=0x80,
                aces=[ace(DOMAIN_ADMINS_SID, "Domain Admins", C.RIGHT_GENERIC_ALL)],
            )
        ]
    )
    assert edges_of(build_doc(doc), C.EDGE_ISSUES_CA) == []
    result = build_doc(doc, include_high_priv=True)
    (edge,) = edges_of(result, C.EDGE_ISSUES_CA)
    assert edge.start == DOMAIN_ADMINS_SID


def test_every_adcs_edge_carries_the_property_bag(dirty):
    result = build_doc(dirty)
    for edge in result.graph.edges:
        assert edge.kind in C.ADCS_EDGE_KINDS
        for prop in C.REQUIRED_EDGE_PROPERTIES:
            assert prop in edge.properties, (edge.kind, prop)
        for prop in ("flags", "enrollment_flags", "name_flags", "edit_flags"):
            assert isinstance(edge.properties[prop], int)
        assert isinstance(edge.properties["evidence"], str) and edge.properties["evidence"]


def test_flags_zero_removes_issues_ca(dirty):
    for entry in dirty["templates"]:
        if entry["name"] == "ESC4-Template":
            entry["flags"] = 0
    result = build_doc(dirty)
    esc4 = node_by_name(result, "ESC4-Template")
    assert esc4 is not None
    assert esc4.id not in {end for _, end in edge_tuples(result, C.EDGE_ISSUES_CA)}
    # 0x1000 was the other bit in 0x1080, so the unrevocable edge goes too.
    assert edges_of(result, C.EDGE_UNREVOCABLE) == []


def test_unrevocable_from_enrollment_flag_only():
    doc = minimal_doc(templates=[template(enrollment_flags=0x4000)])
    result = build_doc(doc)
    (edge,) = edges_of(result, C.EDGE_UNREVOCABLE)
    assert edge.properties["flags"] == 0
    assert edge.properties["enrollment_flags"] == 0x4000
    assert "NOREVOCATIONINFOINISSUEDCERTS" in edge.properties["evidence"]


def test_renew_persist_bits():
    doc = minimal_doc(templates=[template(enrollment_flags=0x40)])
    result = build_doc(doc)
    assert {edge.start for edge in edges_of(result, C.EDGE_RENEW_PERSIST)} == {ALICE_SID}

    doc = minimal_doc(templates=[template(enrollment_flags=0x10000)])
    result = build_doc(doc)
    (edge,) = edges_of(result, C.EDGE_RENEW_PERSIST)
    assert "bypasses the Enroll ACE" in edge.properties["evidence"]


def test_esc2_any_purpose():
    doc = minimal_doc(templates=[template(eku=["2.5.29.37.0"], application_policies=["2.5.29.37.0"])])
    result = build_doc(doc)
    (edge,) = edges_of(result, C.EDGE_ESC2)
    assert edge.start == ALICE_SID
    assert "Any Purpose" in edge.properties["evidence"]


def test_esc2_null_eku():
    doc = minimal_doc(templates=[template(eku=[], application_policies=[])])
    result = build_doc(doc)
    (edge,) = edges_of(result, C.EDGE_ESC2)
    assert "no EKU" in edge.properties["evidence"]
    assert "SubCA" not in edge.properties["evidence"]


def test_esc2_subca_requires_basic_constraints():
    doc = minimal_doc(
        templates=[template(eku=[], application_policies=[], critical_extensions=["2.5.29.19"])]
    )
    result = build_doc(doc)
    (edge,) = edges_of(result, C.EDGE_ESC2)
    assert "SubCA" in edge.properties["evidence"]


def test_esc17_requires_san_and_server_auth():
    doc = minimal_doc(templates=[template(name_flags=0x1, eku=["1.3.6.1.5.5.7.3.1"])])
    result = build_doc(doc)
    (edge,) = edges_of(result, C.EDGE_ESC17)
    assert "ENROLLEE_SUPPLIES_SUBJECT" in edge.properties["evidence"]

    no_san = minimal_doc(templates=[template(name_flags=0, eku=["1.3.6.1.5.5.7.3.1"])])
    assert edges_of(build_doc(no_san), C.EDGE_ESC17) == []

    code_signing = minimal_doc(
        templates=[template(name_flags=0x1, eku=["1.3.6.1.5.5.7.3.3"], application_policies=["1.3.6.1.5.5.7.3.3"])]
    )
    assert edges_of(build_doc(code_signing), C.EDGE_ESC17) == []


def test_esc5_ntauth_generic_all():
    doc = minimal_doc(
        containers=[container("NTAuthCertificates", [ace(ALICE_SID, "alice", C.RIGHT_GENERIC_ALL)])],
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
    (edge,) = edges_of(result, C.EDGE_ESC5)
    target = result.graph.kind_by_id[edge.end]
    assert target == C.KIND_NTAUTH_STORE
    assert edge.properties["rights"] == ["generic_all"]


def test_esc5_containers_and_kra_and_oid():
    doc = minimal_doc(
        containers=[
            container("Certificate Templates", [ace(ALICE_SID, "alice", C.RIGHT_CREATE_CHILD)]),
            container("KRA", [ace(ALICE_SID, "alice", C.RIGHT_WRITE_DAC)]),
        ],
        oid_objects=[
            {
                "name": "1.3.6.1.4.1.311.21.8.1",
                "oid": "1.3.6.1.4.1.311.21.8.1",
                "display_name": "Enrollment Policy",
                "dn": "CN=1.3.6.1.4.1.311.21.8.1,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local",
                "group_link": None,
                "aces": [ace(ALICE_SID, "alice", C.RIGHT_WRITE_OWNER)],
            }
        ],
    )
    result = build_doc(doc)
    kinds = {result.graph.kind_by_id[edge.end] for edge in edges_of(result, C.EDGE_ESC5)}
    assert kinds == {C.KIND_CONTAINER, C.KIND_KRA, C.KIND_ISSUANCE_POLICY}


def test_weak_ca_config_absent_is_not_false():
    doc = minimal_doc(templates=[], cas=[enterprise_ca(config=None)])
    result = build_doc(doc)
    assert edges_of(result, C.EDGE_WEAK_CA_CONFIG) == []


def test_weak_ca_config_edit_flags():
    doc = minimal_doc(cas=[enterprise_ca(config={"source": "rrp", "edit_flags": 0x40000})])
    result = build_doc(doc)
    (edge,) = edges_of(result, C.EDGE_WEAK_CA_CONFIG)
    assert edge.properties["edit_flags"] == 0x40000
    config = next(n for n in result.graph.nodes if n.id == edge.end)
    assert config.kinds == [C.KIND_WEAK_CA_CONFIG]
    assert "ESC6" in edge.properties["weak_bits"]


def test_weak_ca_config_h10_requires_the_bit():
    armed = minimal_doc(
        cas=[
            enterprise_ca(
                config={
                    "source": "rrp",
                    "edit_flags": 0x4,
                    "disable_extension_list_policy": ["1.3.6.1.4.1.311.25.2"],
                }
            )
        ]
    )
    assert len(edges_of(build_doc(armed), C.EDGE_WEAK_CA_CONFIG)) == 1

    unarmed = minimal_doc(
        cas=[
            enterprise_ca(
                config={
                    "source": "rrp",
                    "edit_flags": 0x0,
                    "disable_extension_list_policy": ["1.3.6.1.4.1.311.25.2"],
                }
            )
        ]
    )
    assert edges_of(build_doc(unarmed), C.EDGE_WEAK_CA_CONFIG) == []


def test_unpublished_template_produces_no_esc_edges():
    doc = minimal_doc(templates=[template(published_on=[])])
    assert edges_of(build_doc(doc), C.EDGE_ESC17) == []


def test_absent_published_on_falls_back_to_ca_membership():
    doc = minimal_doc(
        templates=[template(published_on=[], name_flags=0x1)],
        cas=[enterprise_ca(certificate_templates=["ESC17-Web"])],
    )
    assert len(edges_of(build_doc(doc), C.EDGE_ESC17)) == 1
