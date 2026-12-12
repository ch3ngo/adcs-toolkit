# certlog

Parser and reconciler for the AD CS certification authority database
(`C:\Windows\System32\CertLog\<CA>.edb`, an ESE database).

`certlog` answers three questions the built-in tools do not:

1. What did this CA actually issue? One JSONL row per request, with the raw
   request attributes and the parsed certificate (SAN, SID extension, EKUs,
   policies, Basic Constraints, CDP/AIA).
2. Which issued certificates look wrong? A report of the ESC1 shape, missing
   SID extensions, requests that carry `certfile`/`cdc`/`rmd`/partition
   attributes, and CA:TRUE certificates from non-SubCA templates.
3. Which authentications cannot be explained by this CA? A reconciliation of
   the database against 4886/4887 (CA) and 4768 (DC) exports, which surfaces
   golden or forged certificates and H2 certificates that were issued but
   never persisted.

Status: the parser and every finding are covered by tests against synthetic
fixtures with real X.509 certificates (69 tests pass, 03/12/2026). The real
ESE reader is `dissect.esedb`; it opened a copy of the live CA01 database in
wave 3 block 9 (28 requests, reconciled against CA and DC events, see "First
real-EDB run and fixes" below and `results/h2.md`).

Date: 01/12/2026. Series: https://chengo.dev/blog/adcs-00-overview/.

## Install

Python 3.10 or newer.

```bash
cd certlog
python3 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/pip install pytest          # for the test suite
```

Dependencies: `dissect.esedb` (pure Python ESE reader) and `cryptography`.

Alternatively, without installing the package:

```bash
PYTHONPATH=src .venv/bin/python -m certlog --help
```

## Quick start

```bash
# inventory first: table and column names on this build
certlog schema --edb copy.edb --count

# one JSONL row per request
certlog dump --edb copy.edb --jsonl requests.jsonl

# database-only findings
certlog report --edb copy.edb

# join against the exported event logs
certlog reconcile --edb copy.edb \
  --events ca-events.csv --auth auth-4768.csv \
  --template-flags template-flags.json
```

`--edb` also accepts a fixture `.json` (auto-detected by suffix or by a leading
`{`), so the same commands work without Windows:

```bash
certlog report --edb fixtures/vulnerable.json
certlog report --edb fixtures/clean.json
```

**Always run against a copy.** `certlog` opens the file read-only, but an ESE
database that a running service is writing to can be inconsistent, and a
dirty shutdown needs recovery. Copying is covered in `LAB-CHECKLIST.md`.
The database can contain archived private keys (KRA blobs), so treat a copy
as secret and never commit it.

## Commands

### `schema`

Lists the tables and their columns exactly as the source reports them, then
exits. Use it before anything else on a new build. `--count` adds row counts
(it walks every table, so it is slow on a large CA database). `--json` for
machine output.

### `dump`

Writes one JSON object per line, sorted by RequestID. `--jsonl PATH` writes a
file instead of stdout, `--limit N` stops early, `--include-der` embeds the
certificate DER as base64, `--include-raw` embeds the raw database row with
binary values summarised by length and prefix.

Top-level fields per row:

| Field | Meaning |
| --- | --- |
| `request_id` | CA RequestID |
| `requester` | `RequesterName` as stored (`LAB\alice`) |
| `disposition`, `disposition_name` | Request disposition, 3 = ISSUED |
| `template` | `CertificateTemplate` from the attributes, else a template column |
| `serial` | Certificate serial, uppercase hex, no separators |
| `not_before`, `not_after` | UTC ISO 8601, converted from FILETIME |
| `archived_key` | true when an archived key blob is present |
| `crl_partition_index` | from the partition column or the request attribute |
| `distinguished_name` | requested subject, when the schema stores it |
| `attributes` | raw `pwszAttributes` map plus `RequestAttribute` table rows |
| `suspicious_attributes` | subset of `certfile`, `cdc`, `rmd`, `crlpartitionindex`, `certificateusage`, `validityperiod`, `validityperiodunits`, `expirationdate` |
| `certificate` | parsed certificate, or null |
| `certificate_error` | why the certificate blob could not be parsed |

The `certificate` object carries `subject`, `issuer`, `serial`,
`not_before`, `not_after`, `san` (every name form, each as
`{form, value}` and `sid` for the URL form), `sid`, `sid_present`, `eku`,
`eku_names`, `certificate_policies`, `is_ca`, `basic_constraints_present`,
`path_length`, `cdp`, `aia`, `sha256`, `thumbprint_sha1`.

### `report`

Database-only findings, text by default, `--json` for a list. Exit code is 0
unless `--fail-on-findings` is given.

| Code | Severity | Rule |
| --- | --- | --- |
| `SAN_DIFFERS_FROM_REQUESTER` | HIGH | The certificate has a SAN, and no UPN, DNS, email or directory-name identity in it matches the account part of `RequesterName`. This is the ESC1 shape. |
| `CA_TRUE_FROM_NON_SUBCA_TEMPLATE` | HIGH | Basic Constraints CA:TRUE, and the template is not a SubCA/cross-CA template. A subordinate CA certificate issued from a normal template. |
| `NO_SID_EXTENSION` | MEDIUM | No `1.3.6.1.4.1.311.25.2` extension, so strong certificate mapping cannot bind the certificate to an account. |
| `SUSPICIOUS_REQUEST_ATTRIBUTES` | MEDIUM | The request carries one of the attributes that redirect or reshape issuance (`certfile`, `cdc`, `rmd`, `CRLPartitionIndex`, `CertificateUsage`, `ValidityPeriod`, `ValidityPeriodUnits`, `ExpirationDate`). |

The comparison is deliberately conservative: the SAN is compared on the
account part only, so `LAB\alice` matches `alice@lab.local`. A SAN containing
both a matching and a non-matching name is not reported, because that is
normal for a multi-name server certificate. Denied requests and requests with
no certificate blob are skipped. A SubCA certificate legitimately has no SID
extension (it is not an account), so `NO_SID_EXTENSION` will also list those;
read the template field before treating one as exposure.

### `reconcile`

Joins the database against two event exports:

* 4886/4887 (CA): matched on certificate serial (both byte orders), or on
  RequestID when the event has no usable serial.
* 4768 (DC): matched on certificate serial, or on the SHA-1 thumbprint when
  the event carries no serial.

| Code | Severity | Meaning |
| --- | --- | --- |
| `AUTH_CERT_NEVER_ISSUED` | CRITICAL | A 4768 authenticated with a serial that is in neither the database nor the 4886/4887 log. Golden certificate, forged certificate, or a certificate signed by the CA outside the database (ESC12). |
| `AUTH_CERT_ISSUED_BUT_NOT_PERSISTED` | MEDIUM | The serial is in the CA log but not in the database: a logon with an H2 certificate whose issuance was logged and then dropped. |
| `ISSUED_NOT_IN_DATABASE` | HIGH | A 4886/4887 issuance has no database row: H2, a deleted row, or a template with `DONOTPERSISTINDB`. |

`--template-flags` takes a JSON or CSV map of template name to
the template `flags` attribute (MS-CRTD 2.4) and labels the H2 finding with
   the exact reason.
`CT_FLAG_DONOTPERSISTINDB` is `0x1000` in current MS-CRTD; older documents list
`0x400`, so `--donotpersist-flag 0x400` is available. The default is `0x1000`.
Exit code is 0 unless `--fail-on-findings` is given.

## Event CSV format

Both files are produced by `scripts/Export-AdcsEvents.ps1` with `Get-WinEvent`.
Headers are the contract; the reader matches them case and punctuation
insensitively and ignores extra columns.

`ca-events.csv` (4886 and 4887, from the CA's Security log):

```
EventID,TimeCreated,RequestID,Requester,Attributes,SerialNumber
4886,2026-11-20T09:00:00.0000000+00:00,1,LAB\alice,"CertificateTemplate:User\nSAN:upn=...",1A2B...
```

`auth-4768.csv` (4768, from a DC's Security log):

```
EventID,TimeCreated,TargetUserName,CertIssuerName,CertSerialNumber,CertThumbprint
4768,2026-11-21T10:00:00.0000000+00:00,alice@lab.local,LAB-CA01-CA,1A2B...,52E1...
```

Notes:

* `TimeCreated` is ISO 8601 with an offset. `DD/MM/YYYY HH:MM:SS` is also
  accepted.
* 4887 does not normally carry `Attributes` (the SAN gap this series is about),
  and may not carry the serial on some builds. Empty is fine: the reconciler
  then matches on RequestID, and an event with neither is counted as
  unverifiable instead of producing a false finding.
* Serial fields are compared after stripping `0x`, spaces and separators, and
  both byte orders are tried, so the CA database's little endian serial and
  the big endian serial in the events both match.
* Run the script on CA01 for the CA events and on DC01 for 4768. `-IncludeRaw`
  writes the full EventData map per event so the field names of a new build
  can be confirmed without guessing.

## Fixtures and tests

Writing a real ESE file portably is not practical, so the parser layer is
pluggable:

* `DissectSource` reads a real `.edb`.
* `FixtureSource` reads a JSON document with the same `tables -> {columns,
  rows}` shape. Binary values are `{"$b64": "..."}` and FILETIME values are
  `{"$filetime": N}`.

`scripts/make_fixtures.py` regenerates `fixtures/clean.json` and
`fixtures/vulnerable.json` with real DER certificates built by `cryptography`
(run it from the package root after `pip install -e .`). The fixture
certificates use throwaway keys and contain no secrets.

| Fixture | Requests | Expected report | Expected reconcile |
| --- | --- | --- | --- |
| `clean` | 2 | 0 findings | 0 findings |
| `vulnerable` | 5 | 4 findings: one SAN mismatch (ESC1), one no-SID certificate, one `certfile` request, one CA:TRUE from the `User` template | 1 golden serial, 1 issuance with no DB row |

The vulnerable fixture also carries every SAN name form (UPN, DNS, email, IP,
directory name, registered ID, and the `tag:microsoft.com,2022-09-14:sid:` URL
form), an archived key blob, and a CRL partition index.

```bash
.venv/bin/python -m pytest
```

Timestamp handling is a dedicated test file: ESE stores FILETIME ticks since
1601, and a known go-ese bug rendered 2024 dates as 1601 or as a year past
16000. `tests/test_timeutil.py` pins 133485408000000000 to
`2024-01-01T00:00:00Z`.

## Schema handling

Nothing assumes a table or column name. On every run:

* tables are resolved from candidate names, singular and plural
  (`Request`/`Requests`, `Certificate`/`Certificates`);
* columns are resolved per table from candidate names, normalised for case and
  underscores (`Request_CRL_Partition_Index` and `CRLPartitionIndex` both
  resolve);
* the certificate blob column is found by candidate name and, when that fails,
  by trying values until one parses as a DER certificate.

If a real build uses a name that is not in the candidate lists, `schema` shows
it. Add it to `_COLUMN_CANDIDATES` in `src/certlog/model.py`. The
`Extensions` table is enumerated but not decoded; the issued certificate blob
is the source of SAN, SID and the other extensions. If a schema stores no
certificate blob, `dump` still reports the request, its attributes and its
serial, and `certificate_error` says why the certificate is missing.

## Limits and risks

* **`dissect.esedb` on a real CertLog database is unconfirmed.** It is a
  normal ESE 4.1 (Jet Blue) file, which `dissect.esedb` 3.18 is built for, but
  the first real open happens on CA01. If it fails, the fallback is
  `pyesedb`/libesedb; that adapter is not in this release. The lab checklist
  records the exact failure if any.
* A database copied while the service is running, or after a dirty shutdown,
  may need `esentutl /r` on the copy or a `certutil -backupDB` copy. See
  `LAB-CHECKLIST.md`.
* The report is database-relative. A certificate issued by a different CA, or
  one whose row was purged, is only visible through `reconcile`.
* Request attribute parsing follows the `NAME:VALUE` line format and the
  `&`-separated SAN value. An unusual client encoding survives as literal
  text in `attributes`, it is not silently dropped.
* `report` and `reconcile` never write to the database, the event files or the
  network.

## Layout

```
certlog/
  src/certlog/
    cli.py          command line
    sources.py      EseSource, DissectSource, FixtureSource
    schema.py       table and column resolution
    model.py        request rows, serial normalisation, attribute merge
    certs.py        X.509 parsing (SAN forms, SID, EKU, policies, BC, CDP/AIA)
    attributes.py   pwszAttributes parsing
    events.py       event CSV loaders
    report.py       database-only findings
    reconcile.py    DB against 4886/4887 and 4768
    timeutil.py     FILETIME conversion
    sid.py          binary and URL-form SIDs
  scripts/
    Export-AdcsEvents.ps1
    make_fixtures.py
  fixtures/
  tests/
  README.md
  LAB-CHECKLIST.md
```

## First real-EDB run and fixes (wave 3 block 9, 03/12/2026)

Ran against a copy of `C:\\Windows\\System32\\CertLog\\LAB-CA01-CA.edb` from
CA01 (Server 2022 20348.587, 28 requests). Fixes made in place:

1. `sources.py`: `dissect.esedb`'s `EseDB.tables` is a method; `list(...tables)`
   raised "'method' object is not iterable". Use `tables()`.
2. `model.py` `DISPOSITIONS`: CertLog uses `0x14` Issued and `0x15` Revoked
   (not the MS-WCCE request constants); both are mapped now.
3. `model.py`: the `Requests` table has no NotBefore/NotAfter columns on this
   build; the row-level fields now fall back to the parsed certificate.
4. `report.py`: the CA's own self-issued certificate is request 1 with no
   template and was flagged `CA_TRUE_FROM_NON_SUBCA_TEMPLATE`. Excluded
   (no template + machine-account requester). The rule still fires for a real
   CA:TRUE certificate from a named template, which is the H1 shape.
5. `scripts/Export-AdcsEvents.ps1`: wrap both `Get-SecurityEvents` calls in
   `@()`; a single event unrolled to a scalar and `.Count` threw under
   `Set-StrictMode`.
6. Documentation: `CT_FLAG_DONOTPERSISTINDB` (0x1000) is in the template
   `flags` attribute (MS-CRTD 2.4), not `msPKI-Enrollment-Flag`. Help text,
   README and LAB-CHECKLIST corrected.

**Backup caveat.** `certutil -backupDB` alone does **not** give a complete
database while the CA is running: the copy held only requests 1-25 after three
more had been issued, because the recent pages were still in the transaction
logs (`edb0000N.log` in the same backup folder). Stopping CertSvc, copying the
`.edb`, and starting it again produced all 28 rows. The reconciler silently
misses the newest requests otherwise, which is exactly the H2 window.
