from __future__ import annotations

from certlog.attributes import RequestAttributes, parse_attribute_string

CERTFILE = "\\\\10.0.0.99\\share\\x.cer"

RAW = "\r\n".join(
    [
        "CertificateTemplate:User",
        "SAN:upn=administrator%40lab.local&dns=dc01.lab.local",
        f"certfile:{CERTFILE}",
        "cdc:DC01.lab.local",
        "rmd:SomeCriticalName",
        "CRLPartitionIndex:1",
        "CertificateUsage:1.3.6.1.5.5.7.3.2",
        "ValidityPeriod:10",
        "ValidityPeriodUnits:Days",
        "",
    ]
)


def test_parse_pairs_keeps_colons_in_values() -> None:
    entries = parse_attribute_string(RAW)
    values = dict(entries)
    assert values["CertificateTemplate"] == "User"
    assert values["certfile"] == CERTFILE
    assert values["rmd"] == "SomeCriticalName"
    assert values["CertificateUsage"] == "1.3.6.1.5.5.7.3.2"


def test_san_is_url_decoded_and_split() -> None:
    attributes = RequestAttributes.from_string(RAW)
    pairs = attributes.san_entries
    assert ("upn", "administrator@lab.local") in pairs
    assert ("dns", "dc01.lab.local") in pairs


def test_case_insensitive_lookup() -> None:
    attributes = RequestAttributes.from_string(RAW)
    assert attributes.get("certfile") == CERTFILE
    assert attributes.get("CertFile") == CERTFILE
    assert attributes.get("CERTIFICATEUSAGE") == "1.3.6.1.5.5.7.3.2"
    assert attributes.has("crlpartitionindex")
    assert attributes.get("missing") is None


def test_template_and_suspicious_list() -> None:
    attributes = RequestAttributes.from_string(RAW)
    assert attributes.template == "User"
    assert attributes.suspicious == [
        "certfile",
        "cdc",
        "rmd",
        "crlpartitionindex",
        "certificateusage",
        "validityperiod",
        "validityperiodunits",
    ]


def test_last_duplicate_wins() -> None:
    attributes = RequestAttributes.from_string(
        "CertificateTemplate:User\nCertificateTemplate:WebServer\n"
    )
    assert attributes.template == "WebServer"
    assert len(attributes) == 2


def test_bytes_input_and_empty() -> None:
    attributes = RequestAttributes.from_string(b"CertificateTemplate:User\nSAN:dns=a.test")
    assert attributes.template == "User"
    assert attributes.san_entries == [("dns", "a.test")]
    assert len(RequestAttributes.from_string(None)) == 0
    assert len(RequestAttributes.from_string("")) == 0


def test_san_separated_by_commas_is_accepted() -> None:
    attributes = RequestAttributes.from_string("SAN:upn=a@b.test,dns=c.test")
    assert attributes.san_entries == [("upn", "a@b.test"), ("dns", "c.test")]


def test_from_pairs_merges_database_attribute_rows() -> None:
    attributes = RequestAttributes.from_string("SAN:dns=a.test")
    attributes.add("CertificateTemplate", "Computer")
    assert attributes.template == "Computer"
    assert attributes.get("SAN") == "dns=a.test"
    assert attributes.suspicious == []
