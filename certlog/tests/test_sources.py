from __future__ import annotations

from pathlib import Path

import pytest

from certlog.model import serial_keys
from certlog.sources import DissectSource, FixtureSource, SourceError, open_source


def test_fixture_source_shape(vulnerable_path: Path) -> None:
    source = FixtureSource(vulnerable_path)
    tables = source.table_names()
    assert tables == ["Request", "Certificate", "RequestAttribute", "Extension", "CRL"]
    assert "RequestID" in source.column_names("Request")
    rows = list(source.rows("Request"))
    assert len(rows) == 5
    assert rows[0]["RequestID"] == 1
    # binary columns are decoded from the $b64 wrapper
    assert isinstance(rows[0]["SerialNumber"], bytes)
    assert isinstance(rows[0]["NotBefore"], int)


def test_open_source_autodetects_fixture(vulnerable_path: Path, clean_path: Path) -> None:
    source = open_source(vulnerable_path)
    assert source.kind == "fixture"
    source.close()
    with open_source(clean_path) as clean:
        assert len(list(clean.rows("Request"))) == 2


def test_describe_lists_tables_and_columns(vulnerable_path: Path) -> None:
    with open_source(vulnerable_path) as source:
        description = source.describe()
    assert description["kind"] == "fixture"
    names = {table["name"] for table in description["tables"]}
    assert {"Request", "Certificate", "RequestAttribute"} <= names


def test_missing_file_raises() -> None:
    with pytest.raises(SourceError):
        open_source(Path("/nonexistent/file.edb"))


def test_non_ese_file_raises_with_hint(tmp_path: Path) -> None:
    path = tmp_path / "copy.edb"
    path.write_text("this is not an ESE database")
    with pytest.raises(SourceError) as excinfo:
        open_source(path, kind="edb")
    assert "offline copy" in str(excinfo.value)


def test_dissect_source_rejects_json(vulnerable_path: Path) -> None:
    with pytest.raises(SourceError):
        DissectSource(vulnerable_path)


def test_serial_keys_handles_both_byte_orders() -> None:
    byte_reversed = bytes.fromhex("ABCD")
    keys = serial_keys(byte_reversed)
    assert "ABCD" in keys
    assert "CDAB" in keys


def test_serial_keys_forms() -> None:
    assert serial_keys(0x1A2B) == frozenset({"1A2B"})
    assert "1A2B" in serial_keys("0x1a2b")
    assert "1A2B" in serial_keys("1A 2B")
    assert serial_keys("") == frozenset()
    assert serial_keys(None) == frozenset()


def test_row_count(vulnerable_path: Path) -> None:
    with open_source(vulnerable_path) as source:
        assert source.row_count("Request") == 5
        assert source.row_count("Extension") == 0
