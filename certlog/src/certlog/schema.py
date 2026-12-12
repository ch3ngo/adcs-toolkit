"""Runtime resolution of table and column names.

The CA database schema is only partly documented and the names differ between
Windows versions (and between the tables the CA itself uses and the views that
forensic tools expose). Nothing here assumes a name: candidates are matched
after normalisation, then the caller verifies the resolved column actually
holds what it expects.
"""

from __future__ import annotations

import re
from typing import Iterable, Sequence


class SchemaError(RuntimeError):
    """A required table or column could not be resolved."""


def normalise(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def _singular(name: str) -> str:
    if len(name) > 4 and name.endswith("ies"):
        return name[:-3] + "y"
    if len(name) > 3 and name.endswith("es") and not name.endswith("ses"):
        return name[:-2]
    if len(name) > 3 and name.endswith("s"):
        return name[:-1]
    return name


def pick_column(
    columns: Sequence[str],
    *candidates: str,
    contains: Iterable[str] = (),
    required: bool = False,
) -> str | None:
    """Resolve one column name from *candidates*.

    Exact normalised match first, then singular/plural equivalence, then an
    optional containment match. Raises :class:`SchemaError` when required and
    nothing matches.
    """
    normalised = {normalise(column): column for column in columns}

    for candidate in candidates:
        found = normalised.get(normalise(candidate))
        if found is not None:
            return found

    singular_columns = {_singular(key): column for key, column in normalised.items()}
    for candidate in candidates:
        found = singular_columns.get(_singular(normalise(candidate)))
        if found is not None:
            return found

    for needle in contains:
        target = normalise(needle)
        for key, column in normalised.items():
            if target and target in key:
                return column

    if required:
        raise SchemaError(
            f"none of the columns {candidates!r} exist; available: {list(columns)!r}"
        )
    return None


def pick_table(
    tables: Sequence[str],
    *candidates: str,
    exclude: Iterable[str] = (),
    required: bool = False,
) -> str | None:
    """Resolve one table name, honouring an exclusion list."""
    blocked = {normalise(item) for item in exclude}
    allowed = [table for table in tables if normalise(table) not in blocked]

    normalised = {normalise(table): table for table in allowed}
    for candidate in candidates:
        found = normalised.get(normalise(candidate))
        if found is not None:
            return found

    singular_tables = {_singular(key): table for key, table in normalised.items()}
    for candidate in candidates:
        found = singular_tables.get(_singular(normalise(candidate)))
        if found is not None:
            return found

    if required:
        raise SchemaError(f"none of the tables {candidates!r} exist; available: {list(tables)!r}")
    return None
