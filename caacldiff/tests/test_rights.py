"""CA access-mask naming, checked against MS-CSRA 3.1.1.7."""

from caacldiff.rights import decode_mask, right_names


def test_manage_ca_bit_is_administrator():
    decoded = decode_mask(0x00000001)
    assert "ManageCA" in decoded["rights"]
    assert decoded["unknown_bits"] is None


def test_officer_bit_is_manage_certificates():
    assert "ManageCertificates" in right_names(0x00000002)


def test_enroll_bit_is_named_and_implies_read():
    names = right_names(0x00000200)
    assert "Enroll" in names
    assert "Read" in names


def test_all_six_ms_csra_bits():
    decoded = decode_mask(0x0000030F)
    assert set(decoded["rights"]) == {"ManageCA", "ManageCertificates", "Auditor", "Operator", "Read", "Enroll"}


def test_generic_all_implies_every_ca_role():
    names = right_names(0x10000000)
    assert "GenericAll" in names
    for role in ("ManageCA", "ManageCertificates", "Auditor", "Operator", "Read", "Enroll"):
        assert role in names


def test_standard_bits_are_not_confused_with_ca_roles():
    decoded = decode_mask(0x00040000)
    assert "WriteDac" in decoded["rights"]
    assert "ManageCA" not in decoded["rights"]


def test_unknown_bit_is_never_invented():
    decoded = decode_mask(0x00000400)
    assert "UNKNOWN(0x00000400)" in right_names(0x00000400)
    assert decoded["has_unknown"] is True
