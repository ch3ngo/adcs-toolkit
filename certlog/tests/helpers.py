from __future__ import annotations

import base64
import json
from pathlib import Path

from certlog.model import RequestRecord, load_requests
from certlog.sources import open_source


def read_records(path: Path) -> list[RequestRecord]:
    with open_source(path) as source:
        records, _ = load_requests(source)
    return records


def load_document(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def certificate_der(document: dict, request_id: int) -> bytes:
    table = document["tables"]["Certificate"]
    for row in table["rows"]:
        if row["RequestID"] == request_id:
            return base64.b64decode(row["RawCertificate"]["$b64"])
    raise KeyError(f"no certificate row for request {request_id}")
