"""OpenGraph payload validation.

Two layers:

1. ``validate_payload``: structure, edge endpoint kinds and required edge
   properties (the ``--validate`` mode).
2. ``validate_json_schema``: the published node and edge JSON schemas, applied
   per node and per edge when ``jsonschema`` is installed.

Both are offline: no BloodHound instance is contacted.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import acl, constants as C

EDGE_KIND_RE = re.compile(r"^[A-Za-z0-9_]+$")
RESERVED_KIND_PREFIX = "tag_"
PRIMITIVE = (str, int, float, bool)

# Reserved node property: BloodHound maps the top-level id to objectid.
RESERVED_PROPERTIES = frozenset({"objectid"})


@dataclass
class Problem:
    level: str  # "error" or "warning"
    code: str
    message: str
    where: str = ""

    def format(self) -> str:
        loc = f" [{self.where}]" if self.where else ""
        return f"{self.level.upper()} {self.code}{loc}: {self.message}"


def _property_problems(properties: Any, where: str, is_node: bool) -> list[Problem]:
    problems: list[Problem] = []
    if properties is None:
        return problems
    if not isinstance(properties, dict):
        return [Problem("error", "E_PROPERTIES", "properties must be an object", where)]
    for key, value in properties.items():
        if not isinstance(key, str) or not key:
            problems.append(Problem("error", "E_PROPERTY_NAME", "empty property name", where))
            continue
        if key != key.lower():
            problems.append(
                Problem("warning", "W_PROPERTY_CASE", f"property {key!r} is not lowercase", where)
            )
        if is_node and key in RESERVED_PROPERTIES:
            problems.append(
                Problem(
                    "error",
                    "E_RESERVED_PROPERTY",
                    "objectid must not appear in properties; the node id is the objectid",
                    where,
                )
            )
        if isinstance(value, list):
            types = {type(item) for item in value}
            if any(item is None for item in value) or any(
                not isinstance(item, PRIMITIVE) for item in value
            ):
                problems.append(
                    Problem(
                        "error",
                        "E_PROPERTY_TYPE",
                        f"property {key!r} array must contain only primitives",
                        where,
                    )
                )
            elif len(types) > 1:
                problems.append(
                    Problem(
                        "error",
                        "E_PROPERTY_TYPE",
                        f"property {key!r} array must be homogeneous (found {types})",
                        where,
                    )
                )
        elif not isinstance(value, PRIMITIVE):
            problems.append(
                Problem(
                    "error",
                    "E_PROPERTY_TYPE",
                    f"property {key!r} must be a primitive or an array of primitives",
                    where,
                )
            )
    return problems


def _kind_problems(kinds: Any, where: str) -> list[Problem]:
    problems: list[Problem] = []
    if not isinstance(kinds, list) or not kinds:
        return [Problem("error", "E_NODE_KINDS", "kinds must be a non-empty array", where)]
    if len(kinds) > 3:
        problems.append(Problem("error", "E_NODE_KINDS", "at most 3 kinds per node", where))
    for kind in kinds:
        if not isinstance(kind, str) or not kind.strip():
            problems.append(Problem("error", "E_NODE_KINDS", "kind must be a non-empty string", where))
        elif kind.lower().startswith(RESERVED_KIND_PREFIX):
            problems.append(
                Problem("error", "E_RESERVED_KIND", f"reserved kind prefix in {kind!r}", where)
            )
    return problems


def validate_payload(
    payload: Any,
    *,
    kind_by_id: dict[str, str] | None = None,
    external_ids: dict[str, str] | None = None,
) -> list[Problem]:
    """Validate an OpenGraph payload and return every problem found."""
    problems: list[Problem] = []
    kind_by_id = dict(kind_by_id or {})
    external_ids = dict(external_ids or {})

    if not isinstance(payload, dict):
        return [Problem("error", "E_PAYLOAD", "payload must be a JSON object")]

    extra = set(payload) - {"metadata", "graph"}
    if extra:
        problems.append(
            Problem("error", "E_PAYLOAD_KEY", f"unexpected top-level keys: {sorted(extra)}")
        )
    metadata = payload.get("metadata")
    if metadata is not None:
        if not isinstance(metadata, dict):
            problems.append(Problem("error", "E_METADATA", "metadata must be an object"))
        else:
            unknown = set(metadata) - {"source_kind"}
            if unknown:
                problems.append(
                    Problem(
                        "error",
                        "E_METADATA_KEY",
                        f"metadata accepts only source_kind, found {sorted(unknown)}",
                    )
                )

    graph = payload.get("graph")
    if not isinstance(graph, dict):
        return problems + [Problem("error", "E_GRAPH", "graph object is required")]
    graph_extra = set(graph) - {"nodes", "edges"}
    if graph_extra:
        problems.append(
            Problem("error", "E_GRAPH_KEY", f"unexpected graph keys: {sorted(graph_extra)}")
        )
    nodes = graph.get("nodes")
    edges = graph.get("edges")
    if not isinstance(nodes, list) or not isinstance(edges, list):
        return problems + [
            Problem("error", "E_GRAPH", "graph.nodes and graph.edges must be arrays")
        ]

    declared: dict[str, str] = {}
    for i, node in enumerate(nodes):
        where = f"nodes[{i}]"
        if not isinstance(node, dict):
            problems.append(Problem("error", "E_NODE", "node must be an object", where))
            continue
        node_id = node.get("id")
        if not isinstance(node_id, str) or not node_id.strip():
            problems.append(Problem("error", "E_NODE_ID", "id must be a non-empty string", where))
            continue
        where = f"node {node_id}"
        if ":" in node_id:
            problems.append(Problem("error", "E_NODE_ID_COLON", "id must not contain ':'", where))
        if node_id in declared:
            problems.append(Problem("error", "E_DUPLICATE_NODE", "duplicate node id", where))
        problems.extend(_kind_problems(node.get("kinds"), where))
        problems.extend(_property_problems(node.get("properties"), where, is_node=True))
        kinds = node.get("kinds") if isinstance(node.get("kinds"), list) else []
        declared[node_id] = kinds[0] if kinds else ""

    seen_edges: set[tuple[str, str, str]] = set()
    for i, edge in enumerate(edges):
        where = f"edges[{i}]"
        if not isinstance(edge, dict):
            problems.append(Problem("error", "E_EDGE", "edge must be an object", where))
            continue
        kind = edge.get("kind")
        if not isinstance(kind, str) or not EDGE_KIND_RE.match(kind):
            problems.append(
                Problem("error", "E_EDGE_KIND", f"invalid edge kind {kind!r}", where)
            )
            continue
        where = f"edge {kind}[{i}]"
        if kind.lower().startswith(RESERVED_KIND_PREFIX):
            problems.append(Problem("error", "E_RESERVED_KIND", f"reserved kind {kind!r}", where))
        if kind.startswith("ADCS") and kind not in C.ADCS_EDGE_KINDS:
            problems.append(
                Problem("error", "E_UNKNOWN_ADCS_EDGE", f"unrecognised ADCS edge kind {kind!r}", where)
            )

        endpoints: dict[str, Any] = {}
        for side in ("start", "end"):
            endpoint = edge.get(side)
            if not isinstance(endpoint, dict):
                problems.append(Problem("error", "E_ENDPOINT", f"{side} must be an object", where))
                continue
            if endpoint.get("match_by", "id") != "id":
                problems.append(
                    Problem(
                        "error",
                        "E_ENDPOINT_MATCH",
                        f"{side}.match_by must be 'id' (this tool emits identifiers only)",
                        where,
                    )
                )
            if "property_matchers" in endpoint:
                problems.append(
                    Problem(
                        "error",
                        "E_ENDPOINT_MATCH",
                        f"{side} must not carry property_matchers with match_by=id",
                        where,
                    )
                )
            value = endpoint.get("value")
            if not isinstance(value, str) or not value.strip():
                problems.append(
                    Problem("error", "E_ENDPOINT", f"{side}.value must be a non-empty string", where)
                )
                continue
            endpoints[side] = value

        problems.extend(_property_problems(edge.get("properties"), where, is_node=False))

        if kind in C.ADCS_EDGE_KINDS:
            properties = edge.get("properties")
            if not isinstance(properties, dict):
                problems.append(
                    Problem("error", "E_EDGE_PROPERTIES", "ADCS edges require a properties object", where)
                )
            else:
                missing = [p for p in C.REQUIRED_EDGE_PROPERTIES if p not in properties]
                if missing:
                    problems.append(
                        Problem(
                            "error",
                            "E_EDGE_PROPERTIES",
                            f"missing required properties: {', '.join(missing)}",
                            where,
                        )
                    )
                if "evidence" in properties and not str(properties["evidence"]).strip():
                    problems.append(
                        Problem("error", "E_EDGE_EVIDENCE", "evidence must not be empty", where)
                    )
            for prop in ("flags", "enrollment_flags", "name_flags", "edit_flags"):
                if isinstance(properties, dict) and prop in properties:
                    if not isinstance(properties[prop], int) or isinstance(properties[prop], bool):
                        problems.append(
                            Problem(
                                "error",
                                "E_EDGE_PROPERTIES",
                                f"{prop} must be an integer",
                                where,
                            )
                        )

        if len(endpoints) == 2:
            start, end = endpoints["start"], endpoints["end"]
            key = (kind, start, end)
            if key in seen_edges:
                problems.append(Problem("error", "E_DUPLICATE_EDGE", "duplicate edge", where))
            seen_edges.add(key)
            if start == end:
                problems.append(Problem("error", "E_SELF_EDGE", "self-referential edge", where))

            endpoints_expected = C.EDGE_ENDPOINTS.get(kind)
            for side, value in (("start", start), ("end", end)):
                actual = declared.get(value) or external_ids.get(value)
                if not actual:
                    # A SID is a principal objectid in BloodHound even when the
                    # payload does not declare the node and no collection was
                    # supplied.
                    if acl.sid_rid(value) is not None:
                        actual = acl.principal_kind(value)
                    else:
                        problems.append(
                            Problem(
                                "error",
                                "E_UNKNOWN_ENDPOINT",
                                f"{side} id {value!r} is neither declared nor a known object id",
                                where,
                            )
                        )
                        continue
                if endpoints_expected:
                    allowed = endpoints_expected[0 if side == "start" else 1]
                    if actual not in allowed:
                        problems.append(
                            Problem(
                                "error",
                                "E_ENDPOINT_KIND",
                                f"{side} {value!r} is {actual}, expected one of "
                                f"{sorted(allowed)}",
                                where,
                            )
                        )

    return problems


def validate_json_schema(payload: Any, schema_dir: str | Path) -> list[Problem]:
    """Apply the published node and edge JSON schemas, one object at a time."""
    try:
        import jsonschema
    except ImportError:  # pragma: no cover - dev dependency
        return [
            Problem(
                "warning",
                "W_NO_JSONSCHEMA",
                "jsonschema is not installed; schema check skipped (pip install jsonschema)",
            )
        ]

    schema_dir = Path(schema_dir)
    node_schema = json.loads((schema_dir / "opengraph-node.json").read_text(encoding="utf-8"))
    edge_schema = json.loads((schema_dir / "opengraph-edge.json").read_text(encoding="utf-8"))

    problems: list[Problem] = []
    graph = payload.get("graph") if isinstance(payload, dict) else None
    if not isinstance(graph, dict):
        return [Problem("error", "E_GRAPH", "graph object is required")]

    validator = jsonschema.Draft202012Validator
    for i, node in enumerate(graph.get("nodes") or []):
        for error in validator(node_schema).iter_errors(node):
            problems.append(
                Problem(
                    "error",
                    "E_SCHEMA_NODE",
                    f"{'/'.join(str(p) for p in error.absolute_path)}: {error.message}",
                    f"nodes[{i}]",
                )
            )
    for i, edge in enumerate(graph.get("edges") or []):
        for error in validator(edge_schema).iter_errors(edge):
            problems.append(
                Problem(
                    "error",
                    "E_SCHEMA_EDGE",
                    f"{'/'.join(str(p) for p in error.absolute_path)}: {error.message}",
                    f"edges[{i}]",
                )
            )
    return problems


def errors_only(problems: list[Problem]) -> list[Problem]:
    return [p for p in problems if p.level == "error"]
