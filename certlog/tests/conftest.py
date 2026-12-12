from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from certlog.model import RequestRecord, load_requests
from certlog.sources import open_source

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"


@pytest.fixture(scope="session")
def fixtures_dir() -> Path:
    return FIXTURES


@pytest.fixture(scope="session")
def vulnerable_path() -> Path:
    return FIXTURES / "vulnerable.json"


@pytest.fixture(scope="session")
def clean_path() -> Path:
    return FIXTURES / "clean.json"


def read_records(path: Path) -> list[RequestRecord]:
    with open_source(path) as source:
        records, _ = load_requests(source)
    return records


@pytest.fixture(scope="session")
def vulnerable_records(vulnerable_path: Path) -> list[RequestRecord]:
    return read_records(vulnerable_path)


@pytest.fixture(scope="session")
def clean_records(clean_path: Path) -> list[RequestRecord]:
    return read_records(clean_path)


def load_document(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def certificate_der(document: dict, request_id: int) -> bytes:
    table = document["tables"]["Certificate"]
    for row in table["rows"]:
        if row["RequestID"] == request_id:
            return base64.b64decode(row["RawCertificate"]["$b64"])
    raise KeyError(f"no certificate row for request {request_id}")
