"""certutil -getreg dump parsing (the no-RPC fallback)."""

from escaudit.collect.certutil import collect_certutil_dump, parse_certutil_dump

SAMPLE = """
HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\CertSvc\\Configuration\\LAB-CA01-CA\\PolicyModules\\CertificateAuthority_MicrosoftDefault.Policy\\EditFlags:
  EditFlags REG_DWORD = 48000 (294912)
CertUtil: -getreg command completed successfully.

HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\CertSvc\\Configuration\\LAB-CA01-CA\\PolicyModules\\CertificateAuthority_MicrosoftDefault.Policy\\DisableExtensionList:
  DisableExtensionList REG_MULTI_SZ = 1.3.6.1.4.1.311.25.2
CertUtil: -getreg command completed successfully.

HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\CertSvc\\Configuration\\LAB-CA01-CA\\InterfaceFlags:
  InterfaceFlags REG_DWORD = 200 (512)
CertUtil: -getreg command completed successfully.
"""


def test_dword_and_multi_sz_are_parsed():
    blocks = parse_certutil_dump(SAMPLE)
    edit = [b for key, b in blocks.items() if key.endswith("EditFlags")][0]
    assert edit["EditFlags"] == ("REG_DWORD", 294912)

    lists = [b for key, b in blocks.items() if key.endswith("DisableExtensionList")][0]
    assert lists["DisableExtensionList"] == ("REG_MULTI_SZ", ["1.3.6.1.4.1.311.25.2"])


def test_collect_maps_module_list_to_the_module_bucket(tmp_path):
    path = tmp_path / "certutil.txt"
    path.write_text(SAMPLE, encoding="utf-8")
    state = collect_certutil_dump(str(path))
    assert state["status"] == "ok"
    assert state["ca_name"] == "LAB-CA01-CA"
    config = state["config"]
    assert config["edit_flags"] == 294912
    assert config["interface_flags"] == 512
    assert config["disable_extension_list_module"] == ["1.3.6.1.4.1.311.25.2"]
    assert "disable_extension_list_policy" not in config


def test_missing_file_is_reported_not_raised(tmp_path):
    state = collect_certutil_dump(str(tmp_path / "nope.txt"))
    assert state["status"] == "failed"
    assert state["errors"]
