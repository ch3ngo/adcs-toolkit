"""Pluggable database sources.

``DissectSource`` reads a real ``.edb`` through :mod:`dissect.esedb`.
``FixtureSource`` reads a JSON file with the same table/column shape, which is
what the offline tests and the CI use (writing a valid ESE file from scratch
is not practical).

Both expose the same minimal interface, so every layer above only sees table
names, column names and row dictionaries. Column names are resolved by
candidate list at runtime because the CA schema has changed between Windows
versions and because the exact spelling is only confirmed on a real database.
"""

from __future__ import annotations

import base64
import json
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping


class SourceError(RuntimeError):
    """A database could not be opened or read."""


class EseSource(ABC):
    """Minimal read-only view of a CertLog shaped database."""

    kind: str = "unknown"

    def __init__(self, path: str | Path):
        self.path = Path(path)

    @abstractmethod
    def table_names(self) -> list[str]:
        ...

    @abstractmethod
    def column_names(self, table: str) -> list[str]:
        ...

    @abstractmethod
    def rows(self, table: str) -> Iterable[dict[str, Any]]:
        ...

    def row_count(self, table: str) -> int:
        return sum(1 for _ in self.rows(table))

    def describe(self) -> dict[str, Any]:
        """Table and column inventory, without reading row data."""
        tables = []
        for name in self.table_names():
            tables.append({"name": name, "columns": self.column_names(name)})
        return {"path": str(self.path), "kind": self.kind, "tables": tables}

    def close(self) -> None:  # pragma: no cover - overridden where needed
        pass

    def __enter__(self) -> "EseSource":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


class DissectSource(EseSource):
    """Read an ESE database with dissect.esedb (pure Python)."""

    kind = "edb"

    def __init__(self, path: str | Path):
        super().__init__(path)
        try:
            from dissect.esedb import EseDB
        except ImportError as exc:  # pragma: no cover - dependency is declared
            raise SourceError(
                "dissect.esedb is not installed; run `pip install dissect.esedb`"
            ) from exc

        if not self.path.is_file():
            raise SourceError(f"database not found: {self.path}")

        self._fh = None
        try:
            self._fh = self.path.open("rb")
            self._db = EseDB(self._fh)
            # Force the catalog to be parsed now so a corrupt or non-ESE file
            # fails here with a clear message instead of during iteration.
            self._tables = list(self._db.tables())
            self._by_name = {table.name: table for table in self._tables}
        except SourceError:
            raise
        except Exception as exc:
            if self._fh is not None:
                self._fh.close()
                self._fh = None
            raise SourceError(
                f"cannot open {self.path} as an ESE database: {exc}. "
                "Take an offline copy of the CA database (service stopped or VSS) "
                "and run certlog against the copy, never against the live file."
            ) from exc

    def table_names(self) -> list[str]:
        return [table.name for table in self._tables]

    def column_names(self, table: str) -> list[str]:
        try:
            return list(self._by_name[table].column_names)
        except KeyError as exc:
            raise SourceError(f"no such table: {table}") from exc

    def rows(self, table: str) -> Iterator[dict[str, Any]]:
        try:
            ese_table = self._by_name[table]
        except KeyError as exc:
            raise SourceError(f"no such table: {table}") from exc
        for record in ese_table.records():
            try:
                yield record.as_dict()
            except Exception as exc:  # pragma: no cover - damaged page
                raise SourceError(f"failed to read a record from {table}: {exc}") from exc

    def describe(self) -> dict[str, Any]:
        description = super().describe()
        description["engine"] = "dissect.esedb"
        return description

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None


class FixtureSource(EseSource):
    """Read a JSON fixture with the same shape as the database."""

    kind = "fixture"

    def __init__(self, path: str | Path):
        super().__init__(path)
        try:
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise SourceError(f"fixture not found: {self.path}") from exc
        except json.JSONDecodeError as exc:
            raise SourceError(f"fixture is not valid JSON: {exc}") from exc

        tables = document.get("tables")
        if not isinstance(tables, Mapping):
            raise SourceError("fixture has no 'tables' object")

        self.meta = {k: v for k, v in document.items() if k != "tables"}
        self._tables: dict[str, dict[str, Any]] = {}
        for name, table in tables.items():
            if not isinstance(table, Mapping):
                raise SourceError(f"fixture table {name!r} is not an object")
            columns = table.get("columns", [])
            column_names = []
            for column in columns:
                if isinstance(column, Mapping):
                    column_names.append(str(column.get("name")))
                else:
                    column_names.append(str(column))
            self._tables[str(name)] = {
                "columns": column_names,
                "rows": [self._decode_row(row) for row in table.get("rows", [])],
            }

    @staticmethod
    def _decode_row(row: Mapping[str, Any]) -> dict[str, Any]:
        decoded: dict[str, Any] = {}
        for key, value in row.items():
            decoded[key] = _decode_value(value)
        return decoded

    def table_names(self) -> list[str]:
        return list(self._tables)

    def column_names(self, table: str) -> list[str]:
        try:
            return list(self._tables[table]["columns"])
        except KeyError as exc:
            raise SourceError(f"no such table: {table}") from exc

    def rows(self, table: str) -> Iterator[dict[str, Any]]:
        try:
            rows = self._tables[table]["rows"]
        except KeyError as exc:
            raise SourceError(f"no such table: {table}") from exc
        yield from rows


def _decode_value(value: Any) -> Any:
    """Decode the ``{"$b64": ...}`` and ``{"$filetime": ...}`` wrappers."""
    if isinstance(value, Mapping):
        if "$b64" in value:
            return base64.b64decode(value["$b64"])
        if "$filetime" in value:
            return int(value["$filetime"])
        return {key: _decode_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_decode_value(item) for item in value]
    return value


def open_source(path: str | Path, kind: str | None = None) -> EseSource:
    """Open *path* as a fixture or a real ESE database.

    Kind is ``fixture`` or ``edb``. When omitted, a ``.json`` suffix or a file
    that starts with ``{`` is treated as a fixture, everything else as ESE.
    """
    source_path = Path(path)
    if kind == "fixture":
        return FixtureSource(source_path)
    if kind == "edb":
        return DissectSource(source_path)

    if source_path.suffix.lower() == ".json":
        return FixtureSource(source_path)
    try:
        with source_path.open("rb") as handle:
            head = handle.read(64)
    except OSError as exc:
        raise SourceError(f"cannot read {source_path}: {exc}") from exc
    stripped = head.lstrip()
    if stripped.startswith(b"{"):
        return FixtureSource(source_path)
    return DissectSource(source_path)
