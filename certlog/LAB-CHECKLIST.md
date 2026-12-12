# certlog: lab checklist (CA01)

First run against a real CA database. Everything before this point was tested
against the JSON fixtures; nothing here has been executed yet.

Target: CA01 `10.0.0.11`, CA common name `LAB-CA01-CA`, database
`C:\Windows\System32\CertLog\LAB-CA01-CA.edb`.

Do not run `certlog` against the live database file, and do not modify the
lab VM outside this checklist (the lab is owned by the lab wave).

## 1. Preconditions

- [ ] CA01 snapshot taken and named in `lab/lab-manifest.md` (lab notes, not published).
- [ ] Administrative shell on CA01.
- [ ] At least a few issued requests, including one certificate for a user
      with a UPN SAN if possible, so the parser has real data.
- [ ] WSL copy of this tool installed:
      `cd certlog && .venv/bin/pip install -e .`
- [ ] Free space for a database copy (usually tens of MB, more on a busy CA).

## 2. Copy the database

Pick one method. Method B (the CA's own backup API) is the least invasive and
does not stop the service; use A or C if `certutil -backupDB` is unavailable.

### A. Service stopped (simplest, brief CA outage)

```powershell
net stop certsvc
New-Item -ItemType Directory -Force C:\lab\certlog | Out-Null
Copy-Item C:\Windows\System32\CertLog\LAB-CA01-CA.edb C:\lab\certlog\
net start certsvc
Get-FileHash C:\lab\certlog\LAB-CA01-CA.edb -Algorithm SHA256
```

### B. `certutil -backupDB` (no outage)

```powershell
New-Item -ItemType Directory -Force C:\lab\certlog-backup | Out-Null
certutil -backupDB C:\lab\certlog-backup
Get-ChildItem C:\lab\certlog-backup
```

`-backupDB` asks the CA for a consistent copy. The file is written under the
backup directory with the CA database name. Run `certutil -backupDB -?` on this
build if the syntax differs, and record the exact command used.

### C. VSS (no outage, no CA API)

```powershell
# shadow.bat, run elevated, then: diskshadow /s shadow.bat
set context persistent nowriters
add volume c: alias certlog
create
expose %certlog% z:
```

Then copy `Z:\Windows\System32\CertLog\LAB-CA01-CA.edb`, and `unexpose` and
`delete shadows` afterwards. Record the shadow creation time.

### Transfer to WSL

```bash
mkdir -p /tmp/certlog-lab
cp "./artifacts/certlog-backup/LAB-CA01-CA.edb" /tmp/certlog-lab/LAB-CA01-CA.edb
sha256sum /tmp/certlog-lab/LAB-CA01-CA.edb
```

- [ ] Hash matches the Windows `Get-FileHash` output.
- [ ] Copy is under `/tmp/certlog-lab`, not committed to the vault.

## 3. First open and schema inventory

```bash
cd certlog
.venv/bin/certlog schema --edb /tmp/certlog-lab/LAB-CA01-CA.edb --count
```

- [ ] The file opens with `dissect.esedb`. Record the output verbatim.
- [ ] Record the real table names (expected shape: request, certificate,
      request attribute, extension, CRL tables). They may differ from the
      fixture spelling.
- [ ] Record the request table's real column names, especially the
      RequestID, RequesterName, Disposition, RequestAttributes,
      SerialNumber, NotBefore/NotAfter, ArchivedKey, partition index and
      certificate blob columns.
- [ ] If a name is missing from the resolver, add it to `_COLUMN_CANDIDATES`
      in `src/certlog/model.py` and note it here:

```
actual table names:
actual request columns:
actual certificate blob column:
```

If the open fails, record the exception and try `esentutl /r` on the copy
(recovery) or a fresh `-backupDB` copy. Do not retry more than twice.

## 4. Dump and field verification

```bash
.venv/bin/certlog dump --edb /tmp/certlog-lab/LAB-CA01-CA.edb \
  --jsonl /tmp/certlog-lab/requests.jsonl
wc -l /tmp/certlog-lab/requests.jsonl
head -1 /tmp/certlog-lab/requests.jsonl
```

Pick a request with a known certificate and compare:

```powershell
certutil -view -restrict "RequestId=<id>" -out "RequestId,RequesterName,NotBefore,NotAfter,SerialNumber,CertificateTemplate"
```

- [ ] `request_id`, `requester`, `serial`, `template` match `certutil -view`.
- [ ] `not_before`/`not_after` match the CA's displayed dates. Convert the raw
      FILETIME and confirm the UTC value, not a 1601 or year-16458 date.
- [ ] `certificate.sid` matches the account's objectSid, and
      `sid_present` is true for a normal user certificate.
- [ ] `certificate.san` contains the UPN/DNS that `certutil -view` shows in
      the certificate.
- [ ] `attributes` contains the `CertificateTemplate` line, and any `SAN`
      line the client sent.

If the dates are wrong by centuries, stop and capture the raw value: this is
the go-ese class of bug and the fixture test (`tests/test_timeutil.py`) should
already have caught a regression.

If `certificate` is null for every row, the certificate blob column was not
found. Run `schema` again, find the column that holds DER bytes and add it to
the candidate list. Do not guess from the name alone.

## 5. Report on the real database

```bash
.venv/bin/certlog report --edb /tmp/certlog-lab/LAB-CA01-CA.edb --json \
  > /tmp/certlog-lab/report.json
```

- [ ] Every finding can be traced to a real request ID and serial.
- [ ] At least one ESC1-shaped certificate, if the lab issued one, appears as
      `SAN_DIFFERS_FROM_REQUESTER` with the expected SAN.
- [ ] A certificate requested with `certfile` appears as
      `SUSPICIOUS_REQUEST_ATTRIBUTES` and the attribute value is preserved
      byte for byte, including the UNC path.
- [ ] No finding is produced for a normal certificate whose SAN matches the
      requester.

## 6. Event exports

On CA01:

```powershell
cd C:\lab
C:\path\to\Export-AdcsEvents.ps1 -OutDir C:\lab\events -StartTime 2026-11-01 -IncludeRaw
```

On DC01 (`10.0.0.10`): same script, for 4768.

- [ ] `ca-events.csv` has the six expected columns and actual 4886/4887 rows.
- [ ] `auth-4768.csv` has the six expected columns and actual 4768 rows.
- [ ] `-IncludeRaw` output confirms the field names on this build. If 4887
      lacks `Attributes`, that is expected and worth a screenshot for the
      series.
- [ ] Copy both CSVs to `/tmp/certlog-lab/`.

## 7. Reconcile

```bash
.venv/bin/certlog reconcile \
  --edb /tmp/certlog-lab/LAB-CA01-CA.edb \
  --events /tmp/certlog-lab/ca-events.csv \
  --auth /tmp/certlog-lab/auth-4768.csv \
  --template-flags /tmp/certlog-lab/template-flags.json
```

Generate `template-flags.json` on a DC:

```powershell
$configuration = (Get-ADRootDSE).configurationNamingContext
$flags = @{}
# DONOTPERSISTINDB (0x1000) lives in the template `flags` attribute
# (MS-CRTD 2.4), not in msPKI-Enrollment-Flag.
Get-ADObject -SearchBase "CN=Certificate Templates,CN=Public Key Services,CN=Services,$configuration" `
  -Filter * -Properties 'flags' |
  ForEach-Object {
    if ($_.flags) { $flags[$_.Name] = [int64]$_.flags }
  }
$flags | ConvertTo-Json | Set-Content C:\lab\template-flags.json
```

- [ ] A normal certificate yields no reconcile finding.
- [ ] The CA events matched count equals the number of 4886/4887 rows whose
      certificates are in the database.
- [ ] Record the unverifiable count: rows with neither a serial nor a
      thumbprint.

### 7a. H2: issued per events, no DB row (T4 acceptance)

Using the H2 method from the research block (or a disposable template with
`CT_FLAG_DONOTPERSISTINDB` set, `0x1000` in current MS-CRTD, `0x400` in older
documents):

1. Issue one certificate with the persistence-suppressing template or
   attribute.
2. Confirm with `certutil -view -restrict "RequestId=<id>"` that the CA has no
   persisted row, or that the row is absent after issuance.
3. Export 4886/4887 again and rerun `reconcile` with the flags file.

- [ ] Exactly one `ISSUED_NOT_IN_DATABASE` finding for that serial or
      RequestID.
- [ ] With the template flags map, the finding carries
      `donotpersist: true` and the `DONOTPERSISTINDB` reason.
- [ ] The finding does not appear when the same serial is removed from the CSV
      (negative control).
- [ ] Screenshot: the 4887 event, `certutil -view` showing no row, and the
      reconcile output.

### 7b. Golden or ESC12 certificate

After the MockKSP/ESC12 block signs a certificate with a chosen serial and the
certificate is used for a logon:

1. Export 4768 from DC01 for the logon.
2. Rerun `reconcile` with the unchanged database copy.

- [ ] Exactly one `AUTH_CERT_NEVER_ISSUED` for the chosen serial.
- [ ] The finding lists the target user and the issuer name.
- [ ] Negative control: the same 4768 row with the serial of a database
      certificate is not flagged.
- [ ] Screenshot: the 4768 event with the certificate fields and the
      reconcile output.

## 8. Results and cleanup

- [ ] Copy the command outputs and screenshots under the lab wave's evidence
      directory and tell the lab owner which files to link from the post.
      Do not create folders outside `certlog/` from this block.
- [ ] Record the `dissect.esedb` version, the Windows build of CA01, and the
      exact copy method in the results note.
- [ ] Delete the EDB copy from `/tmp/certlog-lab` after the evidence is
      captured. It can contain archived private keys.
- [ ] Never commit the EDB, the event CSVs from the lab, or `template-flags.json`
      if it contains real template names you do not want public.
- [ ] `fixtures/*.json` are safe: throwaway keys, no secrets.

## 9. Known failure modes

| Symptom | Cause | Action |
| --- | --- | --- |
| `cannot open ... as an ESE database` | file copied mid-write, dirty shutdown, or truncated | take a `certutil -backupDB` copy; try `esentutl /r` on the copy; record the error |
| `no request or certificate table found` | table names differ from every candidate | run `schema`, add the real names to `REQUEST_TABLE_CANDIDATES` / `CERT_TABLE_CANDIDATES` |
| `certificate` is null for all rows | certificate blob column not resolved | run `schema`, find the DER column, add it to `_COLUMN_CANDIDATES["certificate"]` |
| all dates are 1601 or year > 16000 | wrong FILETIME conversion somewhere | stop, capture the raw value; the fixture test should catch this |
| 4887 matched only by RequestID | build does not log the serial in 4887 | expected; note the build number for the post |
| report flags every User certificate | those certificates genuinely have no SID extension on this build | verify with `certutil -view`; it is a finding, not a bug |
| reconcile flags a certificate issued elsewhere | the CA log in this database is not the issuing CA | expected: the tool is database-relative by design |

## 10. What to send back

Minimum evidence for the tooling post:

1. `certlog schema` output (table and column names, redact nothing else).
2. One `dump` row with the certificate DER omitted, showing the SAN and SID.
3. The exact FILETIME to date conversion for one request, cross-checked with
   `certutil -view`.
4. The H2 finding, with the 4887 event and the absence of the DB row.
5. The golden/ESC12 finding, with the 4768 event.
6. The negative controls for both findings.
