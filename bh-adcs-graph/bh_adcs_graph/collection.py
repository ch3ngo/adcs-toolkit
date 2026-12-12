"""SharpHound / BloodHound CE collection parsing and object-id resolution.

Only identity and ACL information is read: node ids must reuse the objectids
BloodHound already stores, otherwise the new edges land on orphan nodes. The
parser accepts the common shapes:

- SharpHound 2.x / CE: ``{"data": [{"Kind": "CertTemplate", "Props": {...},
  "ObjectIdentifier": "...", "Aces": [...]}]}``
- OpenGraph-shaped exports: ``{"graph": {"nodes": [{"id": "...",
  "kinds": ["CertTemplate"], "properties": {...}}]}}``

Anything else is walked generically: every mapping that carries a recognisable
kind label and an object id is indexed.
"""

from __future__ import annotations

import json
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from . import constants as C


@dataclass
class CollectionObject:
    object_id: str
    kind: str
    name: str | None = None
    dn: str | None = None
    aces: list[dict[str, Any]] = field(default_factory=list)
    rights_by_sid: dict[str, set[str]] = field(default_factory=dict)

    @property
    def short_name(self) -> str:
        name = (self.name or "").strip().rstrip("$")
        if name:
            return name
        if self.dn:
            first = self.dn.split(",", 1)[0]
            if first.upper().startswith("CN="):
                return first[3:]
        return ""


def _normalise_kind(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    key = "".join(ch for ch in value.lower() if ch.isalnum())
    return C.COLLECTION_KIND_ALIASES.get(key)


def _props_of(obj: dict[str, Any]) -> dict[str, Any]:
    for key in ("Props", "Properties", "properties"):
        value = obj.get(key)
        if isinstance(value, dict):
            return value
    return {}


def _id_of(obj: dict[str, Any], props: dict[str, Any]) -> str | None:
    for candidate in (
        obj.get("ObjectIdentifier"),
        obj.get("objectid"),
        obj.get("id"),
        props.get("objectid"),
        props.get("objectId"),
        props.get("id"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return None


def _ace_right_names(aces: list[dict[str, Any]]) -> dict[str, set[str]]:
    rights: dict[str, set[str]] = {}
    for ace in aces:
        if not isinstance(ace, dict):
            continue
        sid = ace.get("PrincipalSID") or ace.get("principal_sid") or ace.get("trustee_sid")
        right = ace.get("RightName") or ace.get("right_name") or ace.get("right")
        if not sid or not right:
            continue
        rights.setdefault(sid, set()).add(str(right))
    return rights


class ObjectIndex:
    """Lookup from (kind, name/DN/hostname) to BloodHound objectid."""

    def __init__(self) -> None:
        self.objects: dict[str, CollectionObject] = {}
        self._by_key: dict[tuple[str, str], str] = {}
        self.warnings: list[str] = []

    def add(self, obj: CollectionObject) -> None:
        if not obj.object_id or not obj.kind:
            return
        obj.object_id = obj.object_id.replace(":", "-")
        self.objects[obj.object_id] = obj
        keys = {
            (obj.name or "").strip().lower(),
            (obj.dn or "").strip().lower(),
            obj.short_name.strip().lower(),
        }
        for key in keys:
            if key:
                self._by_key.setdefault((obj.kind, key), obj.object_id)
                self._by_key.setdefault((obj.kind, key.rstrip("$")), obj.object_id)

    def resolve(self, kind: str, *keys: str | None) -> str | None:
        for key in keys:
            if not key:
                continue
            candidate = str(key).strip().lower()
            for probe in (candidate, candidate.rstrip("$")):
                found = self._by_key.get((kind, probe))
                if found:
                    return found
        return None

    def get(self, object_id: str) -> CollectionObject | None:
        return self.objects.get(object_id)

    def kind_of(self, object_id: str) -> str | None:
        obj = self.objects.get(object_id)
        return obj.kind if obj else None

    def ids(self) -> set[str]:
        return set(self.objects)

    # -- loading -------------------------------------------------------
    @classmethod
    def from_zip(cls, path: str | Path) -> "ObjectIndex":
        index = cls()
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                if not info.filename.lower().endswith(".json"):
                    continue
                try:
                    payload = json.loads(archive.read(info).decode("utf-8-sig"))
                except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                    index.warnings.append(f"{info.filename}: unreadable JSON ({exc})")
                    continue
                index.add_document(payload)
        return index

    def add_document(self, payload: Any) -> None:
        for candidate in _walk(payload):
            self._add_candidate(candidate)

    def _add_candidate(self, obj: dict[str, Any]) -> None:
        props = _props_of(obj)
        kind = _normalise_kind(obj.get("Kind") or obj.get("kind") or obj.get("Kinds") or obj.get("kinds"))
        if not kind:
            # OpenGraph-shaped node: kinds is a list.
            kinds = obj.get("kinds")
            if isinstance(kinds, list):
                for raw in kinds:
                    kind = _normalise_kind(raw)
                    if kind:
                        break
        if not kind:
            return
        object_id = _id_of(obj, props)
        if not object_id:
            return
        name = (
            props.get("name")
            or props.get("cn")
            or obj.get("name")
            or props.get("displayname")
        )
        dn = props.get("distinguishedname") or props.get("dn") or props.get("distinguishedName")
        aces = obj.get("Aces") or obj.get("aces") or []
        if not isinstance(aces, list):
            aces = []
        self.add(
            CollectionObject(
                object_id=str(object_id),
                kind=kind,
                name=str(name) if name else None,
                dn=str(dn) if dn else None,
                aces=aces,
                rights_by_sid=_ace_right_names(aces),
            )
        )


def _walk(value: Any) -> Iterator[dict[str, Any]]:
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from _walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk(child)


CONTROL_RIGHT_NAMES = frozenset(
    {
        "genericall",
        "genericwrite",
        "writedacl",
        "writeowner",
        "writeowner",
        "createchild",
        "deletechild",
        "owns",
        "allextendedrights",
    }
)


def has_control_right(obj: CollectionObject, sid: str) -> bool:
    """True when the collection ACL grants object control to ``sid``."""
    rights = obj.rights_by_sid.get(sid, set())
    return any(str(right).lower() in CONTROL_RIGHT_NAMES for right in rights)


def control_principals(obj: CollectionObject) -> set[str]:
    out: set[str] = set()
    for sid, rights in obj.rights_by_sid.items():
        if any(str(r).lower() in CONTROL_RIGHT_NAMES for r in rights):
            out.add(sid)
    return out
