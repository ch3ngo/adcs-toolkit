"""Offline input loaders: certutil text, hex dumps, SDDL and binary files."""

from sd_builder import BASE_ACES, basic_ace, build_sd

from caacldiff.collect import (
    load_ad_sd,
    load_registry_blob,
    parse_hex_blob,
    well_known_name,
)

SAMPLE_SD = build_sd(BASE_ACES)


def test_certutil_getreg_line_is_parsed():
    raw = SAMPLE_SD
    text = f"Security REG_BINARY = {raw.hex()}\nCertUtil: -getreg command completed successfully.\n"
    assert parse_hex_blob(text) == raw


def test_hex_dump_lines_are_parsed():
    raw = SAMPLE_SD
    lines = []
    for index in range(0, len(raw), 16):
        chunk = raw[index : index + 16]
        lines.append(f"{index:04x}  " + " ".join(f"{byte:02x}" for byte in chunk))
    assert parse_hex_blob("\n".join(lines)) == raw


def test_wrapped_hex_file_reports_the_offset(tmp_path):
    wrapped = b"\xde\xad\xbe\xef\x00\x00\x00\x00" + SAMPLE_SD
    path = tmp_path / "security.hex"
    path.write_text(wrapped.hex(), encoding="utf-8")
    loaded = load_registry_blob(str(path))
    assert loaded["error"] is None
    assert loaded["sd_offset"] == 8


def test_binary_registry_file_is_passed_through(tmp_path):
    wrapped = b"\xde\xad\xbe\xef\x00\x00\x00\x00" + SAMPLE_SD
    path = tmp_path / "security.bin"
    path.write_bytes(wrapped)
    loaded = load_registry_blob(str(path))
    assert loaded["error"] is None
    assert loaded["data"] == wrapped
    assert loaded["sd_offset"] == 8


def test_ad_sddl_file_is_detected(tmp_path):
    path = tmp_path / "ad.sddl"
    path.write_text("O:BAG:BAD:(A;;0x1;;;S-1-5-21-1-2-3-1105)\n", encoding="utf-8")
    loaded = load_ad_sd(str(path))
    assert loaded["kind"] == "sddl"
    assert loaded["aces"][0]["trustee_sid"] == "S-1-5-21-1-2-3-1105"


def test_plain_binary_ad_file(tmp_path):
    path = tmp_path / "ad.bin"
    path.write_bytes(build_sd([basic_ace("S-1-5-11", 0x100)]))
    loaded = load_ad_sd(str(path))
    assert loaded["kind"] == "binary"
    assert loaded["sd_offset"] == 0


def test_well_known_names_and_rids():
    assert well_known_name("S-1-5-11") == "Authenticated Users"
    assert well_known_name("S-1-5-18") == "LOCAL SYSTEM"
    assert well_known_name("S-1-5-21-9-9-9-512") == "Domain Admins"
    assert well_known_name("S-1-5-21-9-9-9-1105") is None


def test_sid_ldap_filter_is_binary_escaped():
    from caacldiff.collect import _sid_filter

    assert _sid_filter("S-1-5-21-1-2-3-1105") == (
        "\\01\\05\\00\\00\\00\\00\\00\\05\\15\\00\\00\\00"
        "\\01\\00\\00\\00\\02\\00\\00\\00\\03\\00\\00\\00\\51\\04\\00\\00"
    )
    assert _sid_filter("not-a-sid") is None
