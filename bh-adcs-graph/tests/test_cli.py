"""End-to-end CLI tests."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIRTY = ROOT / "tests" / "fixtures" / "dirty_ca.json"
CLEAN = ROOT / "tests" / "fixtures" / "clean_ca.json"


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "bh_adcs_graph", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_cli_builds_and_validates(tmp_path):
    out = tmp_path / "graph.json"
    proc = run(str(DIRTY), "-o", str(out), "--validate", "--json-schema", "--stats")
    assert proc.returncode == 0, proc.stderr
    assert "0 error(s)" in proc.stderr
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["graph"]["edges"]
    assert payload["metadata"]["source_kind"] == "ADCSGraph"


def test_cli_clean_fixture_emits_no_edges(tmp_path):
    out = tmp_path / "graph.json"
    proc = run(str(CLEAN), "-o", str(out), "--validate", "--json-schema")
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["graph"]["edges"] == []
    assert payload["graph"]["nodes"]


def test_cli_stdout(tmp_path):
    proc = run(str(CLEAN), "--no-source-kind")
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert "metadata" not in payload


def test_cli_validate_existing_good_and_bad(tmp_path):
    out = tmp_path / "graph.json"
    assert run(str(DIRTY), "-o", str(out)).returncode == 0

    good = run("--validate-existing", str(out))
    assert good.returncode == 0, good.stderr

    payload = json.loads(out.read_text(encoding="utf-8"))
    payload["graph"]["nodes"][0]["id"] = "bad:id"
    broken = tmp_path / "broken.json"
    broken.write_text(json.dumps(payload), encoding="utf-8")

    bad = run("--validate-existing", str(broken))
    assert bad.returncode == 2
    assert "E_NODE_ID_COLON" in bad.stderr


def test_cli_missing_input_exits_nonzero():
    proc = run("/nonexistent/escaudit.json")
    assert proc.returncode != 0
    assert "input not found" in proc.stderr


def test_cli_rejects_analysis_without_object_data(tmp_path):
    doc = {
        "schema_version": "1.0",
        "tool": "escaudit",
        "kind": "analysis",
        "findings": [],
        "unassessable": [],
    }
    path = tmp_path / "analysis.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    proc = run(str(path))
    assert proc.returncode == 1
    assert "collection document" in proc.stderr


def test_cli_drop_declared_bh_nodes_needs_a_collection(tmp_path):
    # Without a zip every node is synthetic, so the flag is a no-op.
    out = tmp_path / "graph.json"
    proc = run(str(DIRTY), "-o", str(out), "--drop-declared-bh-nodes")
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["graph"]["nodes"]
