"""End to end CLI: offline files, JSON shape, fail-on-diff."""

import json

from sd_builder import ALICE, ad_blob, registry_blob

from caacldiff.cli import main


def _write(tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def test_ad_only_ace_is_exactly_the_diff(tmp_path, capsys):
    ad = _write(tmp_path, "ad.bin", ad_blob(extra=True))
    registry = _write(tmp_path, "security.hex", registry_blob(extra=False).hex().encode())

    assert main(["--ad-sd", ad, "--registry-blob", registry, "--json"]) == 0
    document = json.loads(capsys.readouterr().out)

    assert document["has_diff"] is True
    assert len(document["diff"]["ad_only"]) == 1
    assert document["diff"]["registry_only"] == []
    ace = document["diff"]["ad_only"][0]
    assert ace["trustee_sid"] == ALICE
    assert ace["mask"] == 0x00000001
    assert "ManageCA" in ace["rights"]
    assert document["registry"]["offset"] == 8


def test_registry_only_ace_is_exactly_the_diff(tmp_path, capsys):
    ad = _write(tmp_path, "ad.bin", ad_blob(extra=False))
    registry = _write(tmp_path, "security.bin", registry_blob(extra=True))

    assert main(["--ad-sd", ad, "--registry-blob", registry, "--json"]) == 0
    document = json.loads(capsys.readouterr().out)

    assert document["has_diff"] is True
    assert document["diff"]["ad_only"] == []
    assert len(document["diff"]["registry_only"]) == 1
    assert document["diff"]["registry_only"][0]["trustee_sid"] == ALICE


def test_clean_copies_exit_zero_and_say_identical(tmp_path, capsys):
    ad = _write(tmp_path, "ad.bin", ad_blob(extra=False))
    registry = _write(tmp_path, "security.hex", registry_blob(extra=False).hex().encode())

    assert main(["--ad-sd", ad, "--registry-blob", registry, "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["has_diff"] is False
    assert document["diff"]["summary"]["both"] == 3


def test_fail_on_diff_exits_two(tmp_path):
    ad = _write(tmp_path, "ad.bin", ad_blob(extra=True))
    registry = _write(tmp_path, "security.hex", registry_blob(extra=False).hex().encode())
    assert main(["--ad-sd", ad, "--registry-blob", registry, "--fail-on-diff"]) == 2


def test_fail_on_diff_stays_zero_when_clean(tmp_path):
    ad = _write(tmp_path, "ad.bin", ad_blob(extra=False))
    registry = _write(tmp_path, "security.hex", registry_blob(extra=False).hex().encode())
    assert main(["--ad-sd", ad, "--registry-blob", registry, "--fail-on-diff"]) == 0


def test_table_lists_the_three_sections(tmp_path, capsys):
    ad = _write(tmp_path, "ad.bin", ad_blob(extra=False))
    registry = _write(tmp_path, "security.bin", registry_blob(extra=True))
    assert main(["--ad-sd", ad, "--registry-blob", registry]) == 0
    out = capsys.readouterr().out
    assert "BOTH" in out
    assert "AD ONLY" in out
    assert "REGISTRY ONLY" in out
    assert "ManageCA" in out
    assert "offset 8" in out


def test_sid_map_names_an_offline_sid(tmp_path, capsys):
    ad = _write(tmp_path, "ad.bin", ad_blob(extra=True))
    registry = _write(tmp_path, "security.hex", registry_blob(extra=False).hex().encode())
    sid_map = tmp_path / "sids.json"
    sid_map.write_text(json.dumps({ALICE: "LAB\\alice"}), encoding="utf-8")

    assert main(["--ad-sd", ad, "--registry-blob", registry, "--sid-map", str(sid_map), "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["diff"]["ad_only"][0]["name"] == "LAB\\alice"


def test_json_out_writes_the_same_document(tmp_path, capsys):
    ad = _write(tmp_path, "ad.bin", ad_blob(extra=True))
    registry = _write(tmp_path, "security.hex", registry_blob(extra=False).hex().encode())
    out = tmp_path / "result.json"
    assert main(["--ad-sd", ad, "--registry-blob", registry, "--json-out", str(out)]) == 0
    assert "REGISTRY ONLY" in capsys.readouterr().out
    document = json.loads(out.read_text(encoding="utf-8"))
    assert document["has_diff"] is True


def test_unreadable_side_is_incomplete_and_exits_two(tmp_path, capsys):
    ad = _write(tmp_path, "ad.bin", ad_blob(extra=False))
    bad = tmp_path / "bad.hex"
    bad.write_text("this is not a security descriptor\n", encoding="utf-8")
    assert main(["--ad-sd", ad, "--registry-blob", str(bad)]) == 2
    out = capsys.readouterr().out
    assert "INCOMPLETE" in out
    assert "AD ONLY" not in out
