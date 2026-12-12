"""Parsing of the CA request attribute string (``pwszAttributes``).

The CA database stores request attributes as newline separated ``NAME:VALUE``
pairs, for example::

    CertificateTemplate:User
    SAN:upn=alice@lab.local&dns=host.lab.local
    certfile:\\\\10.0.0.99\\share\\x.cer
    CRLPartitionIndex:1

Names are case-insensitive. The SAN value is a ``&`` separated list of
``key=value`` pairs, usually URL encoded, so ``SAN:upn%3D...`` is decoded too.
"""

from __future__ import annotations

from typing import Any, Iterable, Iterator, Mapping
from urllib.parse import unquote

# Attributes that change how the CA treats the request or where it looks for
# the key material. Their presence on a request is worth reporting.
SUSPICIOUS_ATTRIBUTES: tuple[str, ...] = (
    "certfile",
    "cdc",
    "rmd",
    "crlpartitionindex",
    "certificateusage",
    "validityperiod",
    "validityperiodunits",
    "expirationdate",
)

# Attributes the parser knows about, with the spelling the CA uses.
KNOWN_ATTRIBUTES: tuple[str, ...] = (
    "CertificateTemplate",
    "SAN",
    "certfile",
    "cdc",
    "rmd",
    "CRLPartitionIndex",
    "CertificateUsage",
    "ValidityPeriod",
    "ValidityPeriodUnits",
    "ExpirationDate",
    "RequestId",
    "RequesterName",
)


def _normalise_key(name: str) -> str:
    return "".join(ch for ch in name.strip().lower() if ch.isalnum())


def parse_attribute_string(raw: str | bytes | None) -> list[tuple[str, str]]:
    """Split a raw attribute string into ``(name, value)`` pairs.

    A line without a colon is kept with an empty value so nothing is silently
    dropped. Values may contain colons and backslashes.
    """
    if raw is None:
        return []
    if isinstance(raw, (bytes, bytearray, memoryview)):
        raw = bytes(raw).decode("utf-8", "replace")
    entries: list[tuple[str, str]] = []
    for line in str(raw).replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if not line.strip():
            continue
        name, separator, value = line.partition(":")
        if not separator:
            entries.append((line.strip(), ""))
        else:
            entries.append((name.strip(), value.strip()))
    return entries


class RequestAttributes:
    """Case-insensitive view over the attributes of one request."""

    def __init__(self, entries: Iterable[tuple[str, str]] | None = None):
        self._entries: list[tuple[str, str]] = []
        self._index: dict[str, str] = {}
        for name, value in entries or ():
            self.add(name, value)

    def add(self, name: str, value: str) -> None:
        name = str(name).strip()
        if not name:
            return
        value = "" if value is None else str(value)
        self._entries.append((name, value))
        # Last value wins, matching the CA's own parse of duplicate names.
        self._index[_normalise_key(name)] = value

    def get(self, name: str, default: str | None = None) -> str | None:
        return self._index.get(_normalise_key(name), default)

    def has(self, name: str) -> bool:
        return _normalise_key(name) in self._index

    def value_is_set(self, name: str) -> bool:
        value = self.get(name)
        return bool(value and value.strip())

    @property
    def entries(self) -> list[tuple[str, str]]:
        return list(self._entries)

    def as_dict(self) -> dict[str, str]:
        """Original spelling preserved, useful for JSONL output."""
        result: dict[str, str] = {}
        for name, value in self._entries:
            result[name] = value
        return result

    # -- convenience accessors ------------------------------------------------

    @property
    def template(self) -> str | None:
        value = self.get("CertificateTemplate")
        if value and value.strip():
            return value.strip()
        return None

    @property
    def san_entries(self) -> list[tuple[str, str]]:
        """Parsed SAN sub-attributes, for example ``[("upn", "a@b")]``."""
        raw = self.get("SAN")
        if not raw:
            return []
        decoded = unquote(raw)
        parts: list[tuple[str, str]] = []
        for chunk in decoded.replace(",", "&").split("&"):
            chunk = chunk.strip()
            if not chunk:
                continue
            key, separator, value = chunk.partition("=")
            if not separator:
                parts.append((chunk.strip(), ""))
            else:
                parts.append((key.strip(), value.strip()))
        return parts

    @property
    def suspicious(self) -> list[str]:
        """Names of the attributes from :data:`SUSPICIOUS_ATTRIBUTES` present."""
        found: list[str] = []
        for name in SUSPICIOUS_ATTRIBUTES:
            value = self.get(name)
            if value is not None and value.strip():
                found.append(name)
        return found

    def to_dict(self) -> dict[str, Any]:
        return {
            "entries": [{"name": n, "value": v} for n, v in self._entries],
            "template": self.template,
            "suspicious": self.suspicious,
            "san": [{"name": n, "value": v} for n, v in self.san_entries],
        }

    @classmethod
    def from_string(cls, raw: str | bytes | None) -> "RequestAttributes":
        return cls(parse_attribute_string(raw))

    @classmethod
    def from_mapping(cls, values: Mapping[str, str]) -> "RequestAttributes":
        return cls(values.items())

    @classmethod
    def from_pairs(cls, pairs: Iterable[tuple[str, str]]) -> "RequestAttributes":
        return cls(pairs)

    def __iter__(self) -> Iterator[tuple[str, str]]:
        return iter(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"RequestAttributes({self._entries!r})"
