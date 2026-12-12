"""Collector helpers. Regression for the live-DC raw attribute read."""

from oidlink.collect import _raw_attribute, _raw_values


class AbstractEntry:
    """The shape ldap3's abstract Entry exposes on a live connection."""

    def __init__(self):
        self.entry_raw_attributes = {
            "nTSecurityDescriptor": [b"\x01\x02\x03"],
            "name": [b"ESC13-IssuancePolicy"],
        }


def test_raw_values_uses_entry_raw_attributes():
    entry = AbstractEntry()
    assert _raw_values(entry, "nTSecurityDescriptor") == [b"\x01\x02\x03"]
    assert _raw_attribute(entry, "nTSecurityDescriptor") == b"\x01\x02\x03"


def test_raw_values_is_case_insensitive_and_handles_options():
    entry = AbstractEntry()
    assert _raw_values(entry, "ntsecuritydescriptor") == [b"\x01\x02\x03"]


def test_raw_values_missing_attribute_returns_empty():
    assert _raw_values(AbstractEntry(), "cACertificate") == []
