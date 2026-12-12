"""Validator tests: generated payloads pass, corruptions are caught."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from conftest import build_doc

from bh_adcs_graph import constants as C
from bh_adcs_graph.validate import (
    errors_only,
    validate_json_schema,
    validate_payload,
)

SCHEMA_DIR = Path(__file__).resolve().parent.parent / "schema"


def _built(dirty):
    result = build_doc(dirty)
    payload = result.graph.to_payload()
    return result, payload


def _validate(result, payload):
    return validate_payload(
        payload, kind_by_id=result.graph.kind_by_id, external_ids=result.external_ids
    )


def test_generated_dirty_payload_is_valid(dirty):
    result, payload = _built(dirty)
    problems = _validate(result, payload)
    assert errors_only(problems) == [], [p.format() for p in problems]


def test_generated_clean_payload_is_valid(clean):
    result, payload = _built(clean)
    assert errors_only(_validate(result, payload)) == []


def test_generated_payload_matches_published_json_schemas(dirty):
    _, payload = _built(dirty)
    problems = validate_json_schema(payload, SCHEMA_DIR)
    assert errors_only(problems) == [], [p.format() for p in problems]


def test_clean_payload_matches_published_json_schemas(clean):
    _, payload = _built(clean)
    assert errors_only(validate_json_schema(payload, SCHEMA_DIR)) == []


def test_endpoint_kind_mismatch_is_caught(dirty):
    result, payload = _built(dirty)
    ca_id = next(n.id for n in result.graph.nodes if n.kinds == [C.KIND_ENTERPRISE_CA])
    edge = next(e for e in payload["graph"]["edges"] if e["kind"] == C.EDGE_ISSUES_CA)
    edge["end"]["value"] = ca_id
    codes = {p.code for p in errors_only(_validate(result, payload))}
    assert "E_ENDPOINT_KIND" in codes


def test_missing_required_property_is_caught(dirty):
    result, payload = _built(dirty)
    edge = next(e for e in payload["graph"]["edges"] if e["kind"] == C.EDGE_UNREVOCABLE)
    del edge["properties"]["ca"]
    codes = {p.code for p in errors_only(_validate(result, payload))}
    assert "E_EDGE_PROPERTIES" in codes


def test_non_integer_flag_is_caught(dirty):
    result, payload = _built(dirty)
    edge = next(e for e in payload["graph"]["edges"] if e["kind"] == C.EDGE_ISSUES_CA)
    edge["properties"]["flags"] = "0x1080"
    codes = {p.code for p in errors_only(_validate(result, payload))}
    assert "E_EDGE_PROPERTIES" in codes


def test_colon_in_node_id_is_caught(dirty):
    result, payload = _built(dirty)
    payload["graph"]["nodes"][0]["id"] = "adcs:node:1"
    codes = {p.code for p in errors_only(_validate(result, payload))}
    assert "E_NODE_ID_COLON" in codes


def test_unknown_endpoint_is_caught(dirty):
    result, payload = _built(dirty)
    edge = next(e for e in payload["graph"]["edges"] if e["kind"] == C.EDGE_ISSUES_CA)
    edge["start"]["value"] = "not-a-real-object"
    codes = {p.code for p in errors_only(_validate(result, payload))}
    assert "E_UNKNOWN_ENDPOINT" in codes


def test_undeclared_sid_is_accepted_as_a_principal(dirty):
    # Standalone validation cannot see the AD object data; a SID is still a
    # valid BloodHound objectid for a principal.
    result, payload = _built(dirty)
    edge = next(e for e in payload["graph"]["edges"] if e["kind"] == C.EDGE_ISSUES_CA)
    edge["start"]["value"] = "S-1-5-21-1111111111-2222222222-3333333333-4242"
    codes = {p.code for p in errors_only(_validate(result, payload))}
    assert "E_UNKNOWN_ENDPOINT" not in codes


def test_objectid_property_is_caught(dirty):
    result, payload = _built(dirty)
    payload["graph"]["nodes"][0].setdefault("properties", {})["objectid"] = "x"
    codes = {p.code for p in errors_only(_validate(result, payload))}
    assert "E_RESERVED_PROPERTY" in codes


def test_unexpected_top_level_key_is_caught(dirty):
    result, payload = _built(dirty)
    payload["warnings"] = []
    codes = {p.code for p in errors_only(_validate(result, payload))}
    assert "E_PAYLOAD_KEY" in codes


def test_duplicate_edge_is_caught(dirty):
    result, payload = _built(dirty)
    payload["graph"]["edges"].append(copy.deepcopy(payload["graph"]["edges"][0]))
    codes = {p.code for p in errors_only(_validate(result, payload))}
    assert "E_DUPLICATE_EDGE" in codes


def test_unknown_adcs_edge_kind_is_caught(dirty):
    result, payload = _built(dirty)
    payload["graph"]["edges"][0]["kind"] = "ADCSESC99"
    codes = {p.code for p in errors_only(_validate(result, payload))}
    assert "E_UNKNOWN_ADCS_EDGE" in codes


def test_json_schema_catches_too_many_kinds(dirty):
    _, payload = _built(dirty)
    payload["graph"]["nodes"][0]["kinds"] = ["CertTemplate", "A", "B", "C"]
    codes = {p.code for p in errors_only(validate_json_schema(payload, SCHEMA_DIR))}
    assert "E_SCHEMA_NODE" in codes


def test_structure_validator_catches_homogeneous_violation(dirty):
    result, payload = _built(dirty)
    payload["graph"]["nodes"][0].setdefault("properties", {})["bits"] = ["a", 1]
    codes = {p.code for p in errors_only(_validate(result, payload))}
    assert "E_PROPERTY_TYPE" in codes


def test_published_schema_files_are_loadable():
    for name in ("opengraph-node.json", "opengraph-edge.json"):
        json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))


def test_source_kind_is_appended_scope_only(dirty):
    _, payload = _built(dirty)
    assert payload["metadata"]["source_kind"] == C.OPENGRAPH_SOURCE_KIND
