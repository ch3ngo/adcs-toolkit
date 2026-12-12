#!/usr/bin/env python3
"""Generate the two certlog fixtures: clean and vulnerable.

A real ESE file cannot be written portably from Python, so the fixtures are
JSON documents with the same table/column shape as the CA database. The
certificate blobs inside them are real DER X.509 certificates, built here with
``cryptography``, so the certificate parser is exercised for real.

Run from the package root:

    .venv/bin/python scripts/make_fixtures.py

Fixtures are committed. Regenerating them produces different key material and
therefore different bytes, but the same semantics and the same expected
findings.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import (
    AuthorityInformationAccessOID,
    ExtendedKeyUsageOID,
    NameOID,
    ObjectIdentifier,
)

from certlog.sid import der_octet_string, encode_sid
from certlog.timeutil import datetime_to_filetime

CA_NAME = "LAB-CA01-CA"
DOMAIN = "lab.local"

SIDS = {
    "alice": "S-1-5-21-1111111111-2222222222-3333333333-1105",
    "bob": "S-1-5-21-1111111111-2222222222-3333333333-1106",
    "carol": "S-1-5-21-1111111111-2222222222-3333333333-1107",
    "dave": "S-1-5-21-1111111111-2222222222-3333333333-1108",
    "erin": "S-1-5-21-1111111111-2222222222-3333333333-1109",
    "mallory": "S-1-5-21-1111111111-2222222222-3333333333-1110",
}

SERIALS = {
    "esc1": 0x1A2B3C4D5E6F708192A3B4C5D6E7F801,
    "no_sid": 0x2B3C4D5E6F708192A3B4C5D6E7F802,
    "certfile": 0x3C4D5E6F708192A3B4C5D6E7F80203,
    "ca_true": 0x4D5E6F708192A3B4C5D6E7F8020304,
    "normal": 0x5E6F708192A3B4C5D6E7F802030405,
    "clean_alice": 0x6F708192A3B4C5D6E7F80203040506,
    "clean_bob": 0x708192A3B4C5D6E7F8020304050607,
}

GOLDEN_SERIAL = 0x5F5F5F5F5F5F5F5F5F5F5F5F5F5F5F5F
UNPERSISTED_SERIAL = 0x7A7A7A7A7A7A7A7A7A7A7A7A7A7A7A7A
UNPERSISTED_REQUEST_ID = 9002

NOT_BEFORE = datetime(2026, 11, 1, 0, 0, 0, tzinfo=timezone.utc)
NOT_AFTER = datetime(2027, 11, 1, 0, 0, 0, tzinfo=timezone.utc)


# -- DER helpers --------------------------------------------------------------


def _der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    if length <= 0xFF:
        return bytes([0x81, length])
    return bytes([0x82]) + length.to_bytes(2, "big")


def der_utf8(value: str) -> bytes:
    payload = value.encode("utf-8")
    return b"\x0c" + _der_length(len(payload)) + payload


def other_name_upn(upn: str) -> x509.OtherName:
    return x509.OtherName(ObjectIdentifier("1.3.6.1.4.1.311.20.2.3"), der_utf8(upn))


def sid_extension(sid: str) -> x509.UnrecognizedExtension:
    return x509.UnrecognizedExtension(
        ObjectIdentifier("1.3.6.1.4.1.311.25.2"), der_octet_string(encode_sid(sid))
    )


# -- certificate construction -------------------------------------------------


def build_certificate(
    *,
    common_name: str,
    serial: int,
    sans: list[x509.GeneralName],
    sid: str | None,
    ca: bool = False,
    template_oid: str = "1.3.6.1.4.1.311.21.8.1.1",
    client_auth: bool = True,
    cdp: bool = True,
    aia: bool = True,
) -> tuple[bytes, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            x509.NameAttribute(NameOID.DOMAIN_COMPONENT, "lab"),
            x509.NameAttribute(NameOID.DOMAIN_COMPONENT, "local"),
        ]
    )

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )

    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    else:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )

    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)

    if sid:
        builder = builder.add_extension(sid_extension(sid), critical=False)

    builder = builder.add_extension(
        x509.ExtendedKeyUsage(
            [
                ExtendedKeyUsageOID.CLIENT_AUTH
                if client_auth
                else ExtendedKeyUsageOID.SERVER_AUTH,
                ExtendedKeyUsageOID.SMARTCARD_LOGON,
            ]
        ),
        critical=False,
    )

    builder = builder.add_extension(
        x509.CertificatePolicies(
            [x509.PolicyInformation(ObjectIdentifier(template_oid), None)]
        ),
        critical=False,
    )

    if cdp:
        builder = builder.add_extension(
            x509.CRLDistributionPoints(
                [
                    x509.DistributionPoint(
                        full_name=[
                            x509.UniformResourceIdentifier(
                                f"ldap:///CN={CA_NAME},CN=CDP,CN=Public%20Key%20Services,"
                                f"CN=Services,CN=Configuration,DC=lab,DC=local?"
                                "certificateRevocationList?base?objectClass=cRLDistributionPoint"
                            )
                        ],
                        relative_name=None,
                        reasons=None,
                        crl_issuer=None,
                    )
                ]
            ),
            critical=False,
        )

    if aia:
        builder = builder.add_extension(
            x509.AuthorityInformationAccess(
                [
                    x509.AccessDescription(
                        AuthorityInformationAccessOID.CA_ISSUERS,
                        x509.UniformResourceIdentifier(
                            f"ldap:///CN={CA_NAME},CN=AIA,CN=Public%20Key%20Services,"
                            f"CN=Services,CN=Configuration,DC=lab,DC=local?"
                            "cACertificate?base?objectClass=certificationAuthority"
                        ),
                    ),
                    x509.AccessDescription(
                        AuthorityInformationAccessOID.OCSP,
                        x509.UniformResourceIdentifier("http://ca01.lab.local/ocsp"),
                    ),
                ]
            ),
            critical=False,
        )

    certificate = builder.sign(key, hashes.SHA256())
    der = certificate.public_bytes(serialization.Encoding.DER)
    thumbprint = hashlib.sha1(der).hexdigest().upper()
    return der, thumbprint


# -- fixture rows -------------------------------------------------------------


def serial_to_ese(serial: int) -> bytes:
    """The CA database stores the serial little endian."""
    length = max(16, (serial.bit_length() + 7) // 8)
    return serial.to_bytes(length, "big")[::-1]


def b64(value: bytes) -> dict[str, str]:
    return {"$b64": base64.b64encode(value).decode("ascii")}


def filetime(value: datetime) -> dict[str, int]:
    return {"$filetime": datetime_to_filetime(value)}


def attribute_block(lines: list[str]) -> str:
    return "\n".join(lines) + "\n"


def request_row(
    request_id: int,
    requester: str,
    attributes: str,
    serial: int,
    *,
    disposition: int = 3,
    partition: int = 0,
    archived: bool = False,
    common_name: str,
) -> dict:
    return {
        "RequestID": request_id,
        "RequesterName": requester,
        "Disposition": disposition,
        "RequestAttributes": attributes,
        "SerialNumber": b64(serial_to_ese(serial)),
        "NotBefore": filetime(NOT_BEFORE),
        "NotAfter": filetime(NOT_AFTER),
        "ArchivedKey": b64(b"\x30\x82\x01\x00archived-key-blob" if archived else b""),
        "Request_CRL_Partition_Index": partition,
        "DistinguishedName": f"CN={common_name},DC=lab,DC=local",
        "TemplateName": "",
    }


def certificate_row(request_id: int, serial: int, der: bytes) -> dict:
    return {
        "RequestID": request_id,
        "SerialNumber": b64(serial_to_ese(serial)),
        "RawCertificate": b64(der),
    }


def base_document(name: str, description: str, tables: dict) -> dict:
    return {
        "name": name,
        "description": description,
        "ca_name": CA_NAME,
        "domain": DOMAIN,
        "generated_by": "scripts/make_fixtures.py",
        "schema_note": (
            "Same table and column shape as the CertLog ESE database. Column names are "
            "resolved at runtime by certlog; a real database may spell them differently."
        ),
        "tables": tables,
    }


def table(columns: list[tuple[str, str]], rows: list[dict]) -> dict:
    return {
        "columns": [{"name": column, "type": kind} for column, kind in columns],
        "rows": rows,
    }


REQUEST_COLUMNS = [
    ("RequestID", "long"),
    ("RequesterName", "text"),
    ("Disposition", "long"),
    ("RequestAttributes", "text"),
    ("SerialNumber", "binary"),
    ("NotBefore", "datetime"),
    ("NotAfter", "datetime"),
    ("ArchivedKey", "binary"),
    ("Request_CRL_Partition_Index", "long"),
    ("DistinguishedName", "text"),
    ("TemplateName", "text"),
]

CERTIFICATE_COLUMNS = [
    ("RequestID", "long"),
    ("SerialNumber", "binary"),
    ("RawCertificate", "binary"),
]

ATTRIBUTE_COLUMNS = [
    ("RequestID", "long"),
    ("Name", "text"),
    ("Value", "text"),
]

EXTENSION_COLUMNS = [
    ("RequestID", "long"),
    ("Name", "text"),
    ("Value", "binary"),
]

CRL_COLUMNS = [
    ("CRLNumber", "long"),
    ("CRLPartitionIndex", "long"),
    ("ThisUpdate", "datetime"),
    ("NextUpdate", "datetime"),
    ("RawCRL", "binary"),
]


def build_vulnerable() -> dict:
    esc1_der, esc1_thumb = build_certificate(
        common_name="alice",
        serial=SERIALS["esc1"],
        sans=[
            other_name_upn("administrator@lab.local"),
            x509.DNSName("dc01.lab.local"),
            x509.UniformResourceIdentifier(
                "tag:microsoft.com,2022-09-14:sid:" + SIDS["alice"]
            ),
        ],
        sid=SIDS["alice"],
    )
    no_sid_der, no_sid_thumb = build_certificate(
        common_name="bob",
        serial=SERIALS["no_sid"],
        sans=[other_name_upn("bob@lab.local")],
        sid=None,
    )
    certfile_der, certfile_thumb = build_certificate(
        common_name="carol",
        serial=SERIALS["certfile"],
        sans=[other_name_upn("carol@lab.local"), x509.DNSName("carol.lab.local")],
        sid=SIDS["carol"],
    )
    ca_true_der, ca_true_thumb = build_certificate(
        common_name="dave",
        serial=SERIALS["ca_true"],
        sans=[],
        sid=SIDS["dave"],
        ca=True,
    )
    normal_der, normal_thumb = build_certificate(
        common_name="erin",
        serial=SERIALS["normal"],
        sans=[
            other_name_upn("erin@lab.local"),
            x509.DNSName("erin.lab.local"),
            x509.RFC822Name("erin@lab.local"),
            x509.IPAddress(__import__("ipaddress").ip_address("10.0.0.50")),
            x509.DirectoryName(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "erin")])
            ),
            x509.RegisteredID(ObjectIdentifier("1.3.6.1.4.1.311.21.1")),
            x509.UniformResourceIdentifier(
                "tag:microsoft.com,2022-09-14:sid:" + SIDS["erin"]
            ),
        ],
        sid=SIDS["erin"],
    )

    requests = [
        request_row(
            1,
            "LAB\\alice",
            attribute_block(
                [
                    "CertificateTemplate:User",
                    "SAN:upn=administrator%40lab.local&dns=dc01.lab.local",
                ]
            ),
            SERIALS["esc1"],
            common_name="alice",
        ),
        request_row(
            2,
            "LAB\\bob",
            attribute_block(["SAN:upn=bob@lab.local"]),
            SERIALS["no_sid"],
            common_name="bob",
        ),
        request_row(
            3,
            "LAB\\carol",
            attribute_block(
                [
                    "CertificateTemplate:WebServer",
                    "certfile:\\\\10.0.0.99\\share\\x.cer",
                    "SAN:upn=carol@lab.local&dns=carol.lab.local",
                ]
            ),
            SERIALS["certfile"],
            common_name="carol",
        ),
        request_row(
            4,
            "LAB\\dave",
            attribute_block(["CertificateTemplate:User"]),
            SERIALS["ca_true"],
            common_name="dave",
        ),
        request_row(
            5,
            "LAB\\erin",
            attribute_block(
                [
                    "CertificateTemplate:Computer",
                    "SAN:upn=erin@lab.local&dns=erin.lab.local&email=erin@lab.local",
                ]
            ),
            SERIALS["normal"],
            partition=1,
            archived=True,
            common_name="erin",
        ),
    ]

    certificates = [
        certificate_row(1, SERIALS["esc1"], esc1_der),
        certificate_row(2, SERIALS["no_sid"], no_sid_der),
        certificate_row(3, SERIALS["certfile"], certfile_der),
        certificate_row(4, SERIALS["ca_true"], ca_true_der),
        certificate_row(5, SERIALS["normal"], normal_der),
    ]

    # Request attribute rows: request 2 takes its template from here instead of
    # the raw attribute string. The partition index of request 5 lives in the
    # dedicated column only, so it is not a request attribute finding.
    attributes = [
        {"RequestID": 2, "Name": "CertificateTemplate", "Value": "User"},
    ]

    tables = {
        "Request": table(REQUEST_COLUMNS, requests),
        "Certificate": table(CERTIFICATE_COLUMNS, certificates),
        "RequestAttribute": table(ATTRIBUTE_COLUMNS, attributes),
        "Extension": table(EXTENSION_COLUMNS, []),
        "CRL": table(
            CRL_COLUMNS,
            [
                {
                    "CRLNumber": 42,
                    "CRLPartitionIndex": 0,
                    "ThisUpdate": filetime(NOT_BEFORE),
                    "NextUpdate": filetime(NOT_AFTER),
                    "RawCRL": b64(b"\x30\x00"),
                }
            ],
        ),
    }

    document = base_document(
        "vulnerable",
        (
            "One ESC1 certificate (SAN administrator, requester alice), one certificate "
            "without the SID extension, one request carrying certfile, one CA:TRUE "
            "certificate from the User template, one normal certificate with every SAN "
            "name form and a CRL partition index."
        ),
        tables,
    )
    document["_expected_report"] = {
        "findings": 4,
        "codes": [
            "SAN_DIFFERS_FROM_REQUESTER",
            "NO_SID_EXTENSION",
            "SUSPICIOUS_REQUEST_ATTRIBUTES",
            "CA_TRUE_FROM_NON_SUBCA_TEMPLATE",
        ],
        "requests": [1, 2, 3, 4],
    }
    document["_thumbprints"] = {
        "esc1": esc1_thumb,
        "no_sid": no_sid_thumb,
        "certfile": certfile_thumb,
        "ca_true": ca_true_thumb,
        "normal": normal_thumb,
    }
    return document


def build_clean() -> dict:
    alice_der, alice_thumb = build_certificate(
        common_name="alice",
        serial=SERIALS["clean_alice"],
        sans=[other_name_upn("alice@lab.local"), x509.DNSName("alice.lab.local")],
        sid=SIDS["alice"],
    )
    bob_der, bob_thumb = build_certificate(
        common_name="bob",
        serial=SERIALS["clean_bob"],
        sans=[x509.DNSName("bob.lab.local")],
        sid=SIDS["bob"],
        client_auth=False,
    )

    requests = [
        request_row(
            10,
            "LAB\\alice",
            attribute_block(
                ["CertificateTemplate:User", "SAN:upn=alice@lab.local&dns=alice.lab.local"]
            ),
            SERIALS["clean_alice"],
            common_name="alice",
        ),
        request_row(
            11,
            "LAB\\bob",
            attribute_block(["CertificateTemplate:WebServer", "SAN:dns=bob.lab.local"]),
            SERIALS["clean_bob"],
            common_name="bob",
        ),
    ]
    certificates = [
        certificate_row(10, SERIALS["clean_alice"], alice_der),
        certificate_row(11, SERIALS["clean_bob"], bob_der),
    ]

    tables = {
        "Request": table(REQUEST_COLUMNS, requests),
        "Certificate": table(CERTIFICATE_COLUMNS, certificates),
        "RequestAttribute": table(ATTRIBUTE_COLUMNS, []),
        "Extension": table(EXTENSION_COLUMNS, []),
        "CRL": table(
            CRL_COLUMNS,
            [
                {
                    "CRLNumber": 7,
                    "CRLPartitionIndex": 0,
                    "ThisUpdate": filetime(NOT_BEFORE),
                    "NextUpdate": filetime(NOT_AFTER),
                    "RawCRL": b64(b"\x30\x00"),
                }
            ],
        ),
    }

    document = base_document(
        "clean",
        "Two ordinary User/WebServer certificates, SID extension present, SAN matches the requester.",
        tables,
    )
    document["_expected_report"] = {"findings": 0, "codes": [], "requests": []}
    document["_thumbprints"] = {"clean_alice": alice_thumb, "clean_bob": bob_thumb}
    return document


def write_events(out: Path) -> None:
    vulnerable = json.loads((out / "vulnerable.json").read_text(encoding="utf-8"))
    clean = json.loads((out / "clean.json").read_text(encoding="utf-8"))

    def serial_text(value: int) -> str:
        return format(value, "X").zfill(32)

    with (out / "vulnerable-ca-events.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(
            ["EventID", "TimeCreated", "RequestID", "Requester", "Attributes", "SerialNumber"]
        )
        writer.writerow(
            [
                4886,
                "2026-11-20T09:00:00Z",
                1,
                "LAB\\alice",
                "CertificateTemplate:User\nSAN:upn=administrator%40lab.local&dns=dc01.lab.local",
                serial_text(SERIALS["esc1"]),
            ]
        )
        writer.writerow(
            [
                4887,
                "2026-11-20T09:05:00Z",
                UNPERSISTED_REQUEST_ID,
                "LAB\\mallory",
                "CertificateTemplate:NoPersist",
                serial_text(UNPERSISTED_SERIAL),
            ]
        )

    with (out / "vulnerable-4768.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(
            ["EventID", "TimeCreated", "TargetUserName", "CertIssuerName", "CertSerialNumber", "CertThumbprint"]
        )
        writer.writerow(
            [
                4768,
                "2026-11-21T10:00:00Z",
                "alice@lab.local",
                CA_NAME,
                serial_text(SERIALS["esc1"]),
                vulnerable["_thumbprints"]["esc1"],
            ]
        )
        writer.writerow(
            [
                4768,
                "2026-11-21T10:15:00Z",
                "administrator@lab.local",
                CA_NAME,
                serial_text(GOLDEN_SERIAL),
                "AB" * 20,
            ]
        )

    with (out / "clean-ca-events.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(
            ["EventID", "TimeCreated", "RequestID", "Requester", "Attributes", "SerialNumber"]
        )
        writer.writerow(
            [
                4886,
                "2026-11-20T09:00:00Z",
                10,
                "LAB\\alice",
                "CertificateTemplate:User",
                serial_text(SERIALS["clean_alice"]),
            ]
        )
        writer.writerow(
            [
                4887,
                "2026-11-20T09:10:00Z",
                11,
                "LAB\\bob",
                "CertificateTemplate:WebServer",
                serial_text(SERIALS["clean_bob"]),
            ]
        )

    with (out / "clean-4768.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(
            ["EventID", "TimeCreated", "TargetUserName", "CertIssuerName", "CertSerialNumber", "CertThumbprint"]
        )
        writer.writerow(
            [
                4768,
                "2026-11-21T10:00:00Z",
                "alice@lab.local",
                CA_NAME,
                serial_text(SERIALS["clean_alice"]),
                clean["_thumbprints"]["clean_alice"],
            ]
        )
        writer.writerow(
            [
                4768,
                "2026-11-21T10:10:00Z",
                "bob@lab.local",
                CA_NAME,
                serial_text(SERIALS["clean_bob"]),
                clean["_thumbprints"]["clean_bob"],
            ]
        )

    with (out / "vulnerable-template-flags.json").open("w", encoding="utf-8") as handle:
        json.dump({"NoPersist": "0x1000", "User": "0x0"}, handle, indent=2)
        handle.write("\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "fixtures",
        help="fixtures directory",
    )
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    for name, builder in (("clean", build_clean), ("vulnerable", build_vulnerable)):
        document = builder()
        (args.out / f"{name}.json").write_text(
            json.dumps(document, indent=2) + "\n", encoding="utf-8"
        )
        print(f"wrote {args.out / f'{name}.json'}")

    write_events(args.out)
    print(f"wrote event CSVs to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
