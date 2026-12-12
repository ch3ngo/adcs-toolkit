"""Normalisation of database rows into :class:`RequestRecord` objects."""

from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterable, Mapping

from .attributes import RequestAttributes
from .certs import CertInfo, parse_certificate
from .schema import SchemaError, pick_column, pick_table
from .sources import EseSource
from .timeutil import iso_utc, to_datetime

DISPOSITIONS: dict[int, str] = {
    0: "INCOMPLETE",
    1: "ERROR",
    2: "DENIED",
    3: "ISSUED",
    4: "ISSUED_OUT_OF_BAND",
    5: "UNDER_SUBMISSION",
    # The CA database (CertLog) uses its own disposition values, not the
    # MS-WCCE request constants above: observed on LAB-CA01-CA (20348.587)
    # as 0x14 Issued and 0x15 Revoked.
    20: "ISSUED",
    21: "REVOKED",
    30: "FAILED",
    31: "DENIED",
    32: "PENDING",
}

REQUEST_TABLE_CANDIDATES = ("RequestTable", "Requests", "Request", "RequestsTable")
REQUEST_TABLE_EXCLUDE = ("RequestAttributes", "RequestAttribute", "Attributes", "Extensions")
CERT_TABLE_CANDIDATES = ("Certificates", "Certificate", "CertificateTable", "IssuedCertificates")
ATTRIBUTE_TABLE_CANDIDATES = ("RequestAttributes", "RequestAttribute", "Attributes")

_COLUMN_CANDIDATES: dict[str, tuple[str, ...]] = {
    "request_id": ("RequestID", "RequestId", "Request_ID", "RequestNumber", "RequestIDNumber"),
    "requester": ("RequesterName", "Requester", "Requester_Name", "CallerName", "UserPrincipalName"),
    "disposition": ("Disposition", "RequestDisposition", "Request_Disposition", "Status"),
    "attributes": (
        "RequestAttributes",
        "RequestAttributesString",
        "pwszAttributes",
        "Attributes",
    ),
    "serial": ("SerialNumber", "Serial_Number", "SerialNo", "Serial", "SerialNumberHex"),
    "not_before": ("NotBefore", "Not_Before", "NotValidBefore", "ValidFrom", "EffectiveDate"),
    "not_after": ("NotAfter", "Not_After", "NotValidAfter", "ValidTo", "ExpirationDate"),
    "archived_key": ("ArchivedKey", "Archived_Key", "KeyArchived", "ArchivedKeyBlob", "KeyArchive"),
    "crl_partition": (
        "Request_CRL_Partition_Index",
        "CRLPartitionIndex",
        "CRL_Partition_Index",
        "PartitionIndex",
    ),
    "certificate": (
        "Certificate",
        "RawCertificate",
        "CertificateBlob",
        "IssuedCertificate",
        "CertBlob",
        "CertificateData",
        "DERCertificate",
    ),
    "distinguished_name": ("DistinguishedName", "SubjectName", "Subject", "RequestName"),
    "template": ("TemplateName", "Template", "CertificateTemplate", "Template_Common_Name"),
    "ca_name": ("CAName", "CA_Name"),
}


def hex_serial(value: Any) -> str | None:
    """Render a serial in a display form, without guessing the byte order."""
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        if not raw:
            return None
        return raw.hex().upper()
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return format(value, "X")
    if isinstance(value, str):
        text = value.strip().replace(" ", "").replace(":", "").replace("-", "")
        if text.lower().startswith("0x"):
            text = text[2:]
        return text.upper() or None
    return None


def serial_keys(value: Any) -> frozenset[str]:
    """All normalised candidate forms of a serial number.

    The CA database stores the serial as a little endian byte array in some
    schemas and as text in others, while 4768 events and certificates use the
    big endian value. Both byte orders are returned so a join never depends on
    knowing which one the source used.
    """
    forms: set[str] = set()

    if value is None or isinstance(value, bool):
        return frozenset()

    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        if not raw:
            return frozenset()
        for candidate in (raw, raw[::-1]):
            text = candidate.hex().upper().lstrip("0")
            if text:
                forms.add(text)
        return frozenset(forms)

    if isinstance(value, int):
        if value >= 0:
            forms.add(format(value, "X").lstrip("0") or "0")
        return frozenset(forms)

    text = str(value).strip()
    if not text:
        return frozenset()
    if text.lower().startswith("0x"):
        text = text[2:]
    compact = re.sub(r"[^0-9A-Fa-f]", "", text)
    if compact and len(compact) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", compact):
        raw = bytes.fromhex(compact)
        forms.add(compact.upper().lstrip("0"))
        forms.add(raw[::-1].hex().upper().lstrip("0"))
    elif text.isdigit():
        forms.add(format(int(text), "X").lstrip("0") or "0")
    return frozenset(form for form in forms if form)


def _truthy(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, (bytes, bytearray, memoryview)):
        return len(value) > 0
    if isinstance(value, str):
        return bool(value.strip())
    return bool(value)


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        return {"len": len(raw), "sha256_prefix": raw[:16].hex().upper()}
    if isinstance(value, datetime):
        return iso_utc(value)
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    return repr(value)


@dataclass
class RequestRecord:
    request_id: int | None = None
    requester: str = ""
    disposition: int | None = None
    attributes: RequestAttributes = field(default_factory=RequestAttributes)
    serial_raw: Any = None
    serial: str | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    archived_key: bool = False
    crl_partition_index: int | None = None
    template: str | None = None
    distinguished_name: str | None = None
    cert: CertInfo | None = None
    cert_error: str | None = None
    source_table: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def disposition_name(self) -> str | None:
        if self.disposition is None:
            return None
        return DISPOSITIONS.get(self.disposition, f"0x{self.disposition:X}")

    @property
    def serial_keys(self) -> frozenset[str]:
        keys = set(serial_keys(self.serial_raw))
        if self.cert is not None:
            keys.update(serial_keys(self.cert.serial_int))
        if self.serial:
            keys.update(serial_keys(self.serial))
        return frozenset(keys)

    @property
    def issued(self) -> bool:
        return self.cert is not None

    def to_dict(self, include_der: bool = False, include_raw: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "request_id": self.request_id,
            "requester": self.requester,
            "disposition": self.disposition,
            "disposition_name": self.disposition_name,
            "template": self.template,
            "serial": self.serial,
            "not_before": iso_utc(self.not_before),
            "not_after": iso_utc(self.not_after),
            "archived_key": self.archived_key,
            "crl_partition_index": self.crl_partition_index,
            "distinguished_name": self.distinguished_name,
            "attributes": self.attributes.as_dict(),
            "suspicious_attributes": self.attributes.suspicious,
            "certificate": self.cert.to_dict(include_der=include_der) if self.cert else None,
            "certificate_error": self.cert_error,
            "source_table": self.source_table,
        }
        if include_raw:
            payload["raw_row"] = _jsonable(self.raw)
        return payload


def _int_or_none(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


class DatabaseReader:
    """Read one source and return :class:`RequestRecord` objects."""

    def __init__(self, source: EseSource):
        self.source = source
        self.warnings: list[str] = []
        self.tables = list(source.table_names())

    def _resolve_schema(self) -> tuple[str, str | None, str | None]:
        request_table = pick_table(
            self.tables,
            *REQUEST_TABLE_CANDIDATES,
            exclude=REQUEST_TABLE_EXCLUDE,
            required=False,
        )
        cert_table = pick_table(
            self.tables, *CERT_TABLE_CANDIDATES, exclude=("RequestAttributes",), required=False
        )
        attribute_table = pick_table(self.tables, *ATTRIBUTE_TABLE_CANDIDATES, required=False)

        if request_table is None:
            # Some schemas keep everything in one table named Certificates.
            if cert_table is None:
                raise SchemaError(
                    "no request or certificate table found; tables present: "
                    + ", ".join(self.tables)
                )
            request_table = cert_table
            cert_table = None

        return request_table, cert_table, attribute_table

    def read(self) -> list[RequestRecord]:
        request_table, cert_table, attribute_table = self._resolve_schema()
        request_columns = list(self.source.column_names(request_table))

        records: list[RequestRecord] = []

        attribute_map = self._read_attributes(attribute_table)
        cert_index, cert_columns = self._read_cert_table(cert_table, request_table)

        request_cert_column = pick_column(
            request_columns, *_COLUMN_CANDIDATES["certificate"]
        )
        if request_cert_column is None and not cert_index:
            discovered = self._discover_cert_column(request_table, request_columns)
            request_cert_column = discovered

        column_map = {
            field: pick_column(request_columns, *candidates)
            for field, candidates in _COLUMN_CANDIDATES.items()
            if field != "certificate"
        }
        if column_map["request_id"] is None:
            raise SchemaError(
                f"no request id column in table {request_table!r}; "
                f"columns: {request_columns!r}"
            )

        for row in self.source.rows(request_table):
            record = self._build_record(
                row,
                request_table=request_table,
                column_map=column_map,
                cert_column=request_cert_column,
                attribute_map=attribute_map,
                cert_index=cert_index,
            )
            records.append(record)

        if cert_table and cert_table != request_table and not records:
            # No request table rows: fall back to the certificate table alone.
            self.warnings.append(
                f"request table {request_table!r} was empty; certificate table only"
            )

        records.sort(key=lambda r: (r.request_id is None, r.request_id or 0))
        return records

    def _read_attributes(self, attribute_table: str | None) -> dict[int, list[tuple[str, str]]]:
        if not attribute_table:
            return {}
        columns = list(self.source.column_names(attribute_table))
        request_id_column = pick_column(columns, *_COLUMN_CANDIDATES["request_id"])
        name_column = pick_column(columns, "Name", "AttributeName", "Attribute_Name")
        value_column = pick_column(columns, "Value", "AttributeValue", "Attribute_Value", "Data")
        if not request_id_column or not name_column or not value_column:
            self.warnings.append(
                f"table {attribute_table!r} does not look like a request attribute table"
            )
            return {}

        result: dict[int, list[tuple[str, str]]] = {}
        for row in self.source.rows(attribute_table):
            request_id = _int_or_none(row.get(request_id_column))
            if request_id is None:
                continue
            name = row.get(name_column)
            value = row.get(value_column)
            if name is None:
                continue
            result.setdefault(request_id, []).append((str(name), "" if value is None else str(value)))
        return result

    def _read_cert_table(
        self, cert_table: str | None, request_table: str
    ) -> tuple[dict[str, bytes], list[str]]:
        """Index certificate blobs by request id and by serial key."""
        index: dict[str, bytes] = {}
        if not cert_table or cert_table == request_table:
            return index, []

        columns = list(self.source.column_names(cert_table))
        cert_column = pick_column(columns, *_COLUMN_CANDIDATES["certificate"])
        if cert_column is None:
            cert_column = self._discover_cert_column(cert_table, columns)
        if cert_column is None:
            self.warnings.append(f"no certificate blob column found in {cert_table!r}")
            return index, columns

        request_id_column = pick_column(columns, *_COLUMN_CANDIDATES["request_id"])
        serial_column = pick_column(columns, *_COLUMN_CANDIDATES["serial"])

        for row in self.source.rows(cert_table):
            blob = _as_certificate_bytes(row.get(cert_column))
            if blob is None:
                continue
            request_id = _int_or_none(row.get(request_id_column)) if request_id_column else None
            if request_id is not None:
                index[f"req:{request_id}"] = blob
            if serial_column:
                for key in serial_keys(row.get(serial_column)):
                    index[f"serial:{key}"] = blob
        return index, columns

    def _discover_cert_column(self, table: str, columns: list[str]) -> str | None:
        """Find a DER certificate column by trying values, not by name alone."""
        candidates = [
            column
            for column in columns
            if "cert" in column.lower() and "template" not in column.lower()
        ]
        for column in candidates:
            for row in itertools.islice(self.source.rows(table), 200):
                value = row.get(column)
                blob = _as_certificate_bytes(value)
                if blob is None:
                    continue
                try:
                    parse_certificate(blob)
                except ValueError:
                    continue
                return column
        return None

    def _build_record(
        self,
        row: Mapping[str, Any],
        *,
        request_table: str,
        column_map: dict[str, str | None],
        cert_column: str | None,
        attribute_map: dict[int, list[tuple[str, str]]],
        cert_index: dict[str, bytes],
    ) -> RequestRecord:
        request_id = _int_or_none(row.get(column_map["request_id"])) if column_map["request_id"] else None
        record = RequestRecord(request_id=request_id, source_table=request_table)

        requester_column = column_map.get("requester")
        if requester_column:
            value = row.get(requester_column)
            record.requester = "" if value is None else str(value).strip()

        disposition_column = column_map.get("disposition")
        if disposition_column:
            record.disposition = _int_or_none(row.get(disposition_column))

        record.attributes = RequestAttributes.from_string(
            row.get(column_map["attributes"]) if column_map.get("attributes") else None
        )
        if request_id is not None:
            for name, value in attribute_map.get(request_id, ()):
                record.attributes.add(name, value)

        record.serial_raw = row.get(column_map["serial"]) if column_map.get("serial") else None

        for field_name in ("not_before", "not_after"):
            column = column_map.get(field_name)
            if column:
                try:
                    setattr(record, field_name, to_datetime(row.get(column)))
                except (TypeError, ValueError) as exc:
                    self.warnings.append(f"request {request_id}: bad {field_name}: {exc}")

        archived_column = column_map.get("archived_key")
        if archived_column:
            record.archived_key = _truthy(row.get(archived_column))

        partition_column = column_map.get("crl_partition")
        if partition_column:
            record.crl_partition_index = _int_or_none(row.get(partition_column))
        if record.crl_partition_index is None:
            raw_partition = record.attributes.get("CRLPartitionIndex")
            record.crl_partition_index = _int_or_none(raw_partition)

        template_column = column_map.get("template")
        column_template = row.get(template_column) if template_column else None
        record.template = record.attributes.template or (
            str(column_template).strip() if column_template else None
        )

        dn_column = column_map.get("distinguished_name")
        if dn_column:
            value = row.get(dn_column)
            record.distinguished_name = str(value).strip() if value is not None else None

        blob = _as_certificate_bytes(row.get(cert_column)) if cert_column else None
        candidates: list[bytes] = []
        if blob is not None:
            candidates.append(blob)
        if request_id is not None:
            indexed = cert_index.get(f"req:{request_id}")
            if indexed is not None:
                candidates.append(indexed)
        for key in serial_keys(record.serial_raw):
            indexed = cert_index.get(f"serial:{key}")
            if indexed is not None:
                candidates.append(indexed)

        errors: list[str] = []
        for candidate in candidates:
            try:
                record.cert = parse_certificate(candidate)
                record.serial = record.cert.serial_hex
                break
            except ValueError as exc:
                errors.append(str(exc))

        # The CertLog Requests table has no NotBefore/NotAfter columns on
        # Server 2022 (observed on 20348.587); the values live in the parsed
        # certificate. Fill the row-level fields from it when the columns
        # were absent so JSONL consumers do not have to re-parse the DER.
        if record.cert is not None:
            if record.not_before is None:
                record.not_before = record.cert.not_before
            if record.not_after is None:
                record.not_after = record.cert.not_after

        if record.cert is None:
            if candidates:
                record.cert_error = errors[0] if errors else "certificate blob could not be parsed"
            elif record.serial_raw is not None:
                record.serial = hex_serial(record.serial_raw)
                record.cert_error = "no certificate blob found for this request"

        record.raw = dict(row)
        return record


def _as_certificate_bytes(value: Any) -> bytes | None:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value) or None
    return None


def load_requests(source: EseSource) -> tuple[list[RequestRecord], list[str]]:
    """Read every request from *source*, returning records and warnings."""
    reader = DatabaseReader(source)
    records = reader.read()
    return records, reader.warnings


__all__ = [
    "DISPOSITIONS",
    "DatabaseReader",
    "RequestRecord",
    "hex_serial",
    "load_requests",
    "serial_keys",
]
