"""Graph model and OpenGraph payload serialisation."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from . import constants as C

_ID_SLUGS = {
    C.KIND_CERT_TEMPLATE: "template",
    C.KIND_ENTERPRISE_CA: "ca",
    C.KIND_ROOT_CA: "rootca",
    C.KIND_NTAUTH_STORE: "ntauth",
    C.KIND_ISSUANCE_POLICY: "policy",
    C.KIND_KRA: "kra",
    C.KIND_WEAK_CA_CONFIG: "weakca",
    C.KIND_CONTAINER: "container",
    C.KIND_COMPUTER: "computer",
    C.KIND_USER: "user",
    C.KIND_GROUP: "group",
}

_COLON = re.compile(r":")


def synthetic_id(kind: str, key: str) -> str:
    """Deterministic id for an object with no BloodHound objectid.

    Stable across runs so repeated exports merge instead of duplicating.
    Never used when the collection supplies a real objectid.
    """
    slug = _ID_SLUGS.get(kind, "object")
    digest = hashlib.sha256(f"{kind}|{key.strip().lower()}".encode("utf-8")).hexdigest()
    return f"adcs-{slug}-{digest[:24]}"


def normalise_id(value: str) -> str:
    """OpenGraph does not support colons in node ids."""
    return _COLON.sub("-", str(value).strip())


@dataclass
class Node:
    id: str
    kinds: list[str]
    properties: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"id": self.id, "kinds": list(self.kinds)}
        if self.properties:
            out["properties"] = dict(self.properties)
        return out


@dataclass
class Edge:
    kind: str
    start: str
    end: str
    properties: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "kind": self.kind,
            "start": {"match_by": "id", "value": self.start},
            "end": {"match_by": "id", "value": self.end},
        }
        if self.properties:
            out["properties"] = dict(self.properties)
        return out


class Graph:
    """Collects nodes and edges, de-duplicating both by identity."""

    def __init__(self) -> None:
        self._nodes: dict[str, Node] = {}
        self._edges: dict[tuple[str, str, str], Edge] = {}
        self.kind_by_id: dict[str, str] = {}
        self.warnings: list[str] = []

    # -- nodes ---------------------------------------------------------
    def add_node(
        self,
        node_id: str,
        kind: str,
        properties: dict[str, Any] | None = None,
        extra_kinds: Iterable[str] = (),
    ) -> str:
        node_id = normalise_id(node_id)
        kinds = [kind, *extra_kinds]
        existing = self._nodes.get(node_id)
        if existing:
            for extra in kinds:
                if extra not in existing.kinds:
                    existing.kinds.append(extra)
                    del existing.kinds[3:]
            if properties:
                existing.properties.update(
                    {k: v for k, v in properties.items() if k not in existing.properties}
                )
        else:
            self._nodes[node_id] = Node(node_id, kinds[:3], dict(properties or {}))
        self.kind_by_id.setdefault(node_id, kind)
        return node_id

    def has_node(self, node_id: str) -> bool:
        return normalise_id(node_id) in self._nodes

    # -- edges ---------------------------------------------------------
    def add_edge(self, kind: str, start: str, end: str, properties: dict[str, Any]) -> bool:
        start = normalise_id(start)
        end = normalise_id(end)
        if start == end:
            return False
        key = (kind, start, end)
        if key in self._edges:
            return False
        self._edges[key] = Edge(kind, start, end, dict(properties))
        return True

    # -- output --------------------------------------------------------
    @property
    def nodes(self) -> list[Node]:
        return list(self._nodes.values())

    @property
    def edges(self) -> list[Edge]:
        return list(self._edges.values())

    def to_payload(self, source_kind: str | None = C.OPENGRAPH_SOURCE_KIND) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "graph": {
                "nodes": [n.to_dict() for n in self.nodes],
                "edges": [e.to_dict() for e in self.edges],
            }
        }
        if source_kind:
            payload = {"metadata": {"source_kind": source_kind}, **payload}
        return payload

    def edge_kinds(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for edge in self.edges:
            counts[edge.kind] = counts.get(edge.kind, 0) + 1
        return counts
