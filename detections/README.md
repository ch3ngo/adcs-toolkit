# AD CS detection pack

Detection content for the AD CS research series: audit readiness and enabling
scripts, Sigma rules, Sentinel/Defender KQL, and fixtures. Written 01/12/2026
for the `lab.local` series. Everything here is lab tooling: the Sigma rules are
validated and nothing here has been run against a production domain controller
or CA.

Fixture status (updated 03/12/2026): 19 of the 25 rules have at least one
**real capture** (`synthetic: false`, with the record ID and capture time),
usually the positive fixture: ESC1 (both rules),
ESC2, ESC3/ESC7 (CA role change), ESC3 on-behalf-of (4887, both fixtures),
ESC4 (both rules), ESC5, ESC6, ESC8, the
ESC9/ESC10 identity swap (5136), ESC11, ESC14, ESC15, ESC17, Shadow
Credentials, the CA key backup (three fixtures from R1 item 39), the H1
`flags` rule and the KDC certificate-mapping events (39/40/41, three fixtures
from R1 item 16). ESC4/ESC5 came from the ESC4/ESC5 block after a
SACL was added to the PKI objects, which is the prerequisite for 5136 on those
objects. Still fully synthetic: `adcs_esc16_disableextensionlist_modified`
(registry write, no Sysmon/4657 telemetry captured), `adcs_esc9_esc10_upn_change_4738`,
`adcs_golden_certificate_unrecorded_serial`, `adcs_request_legacy_attributes`
(a real Certighost 4886 with `cdc:`/`rmd:` exists in
`evidence/03-attacks/certighost/` but is not a fixture yet) and
`adcs_template_enrollment_flag_no_security_extension`. ESC13 joined that
list on 03/12/2026: its only real capture (record 18417) turned out to be
the link DELETE half (`%%14675`, the removal, not the creation), so the
positive fixture is synthetic with the corrected value-added code until an
add capture exists. The pytest contract
accepts both and requires a `captured` timestamp on real ones. Three findings from that capture are worth reading before you
rely on the rules:

- Certify 2.0 requests carry **no** `CertificateTemplate:` and **no** `SAN:upn=`
  in the 4886/4887 Attributes field (only `ccm:<host>`). A rule that keys on the
  SAN string silently misses a Certify-based ESC1. See `../results/esc1.md`.
- 4899 carries only the attributes that changed (`NewTemplateContent`), and
  4898 carries the whole template. The flag-text rule therefore matches 4899
  only when the name flag itself changed.
- 4898 fired 90 to 117 times per four hours of ordinary lab activity.

## What problem this solves

Most AD CS detection advice assumes telemetry that a default Windows estate
does not produce. 4898/4899/4900 need `EDITF_AUDITCERTTEMPLATELOAD`, which is
off by default. 5136 needs Directory Service Changes auditing. 4657 needs a
SACL on the registry key. A rule that assumes any of these exists is silently
dead in most environments.

The three PowerShell scripts measure that gap, close it, and prove it closed
with real events and measured latency. The rules are the content that consumes
the telemetry once it exists.

## Layout

```
detections/
  scripts/
    AdcsAudit.Common.ps1              shared helpers (read-only except auditpol set)
    Get-AdcsAuditReadiness.ps1        what you will actually receive, per event ID
    Enable-AdcsAudit.ps1              enable + record prior state + rollback
    Test-AdcsTemplateAudit.ps1        prove 4899/5136 fire, measure latency
    Convert-AdcsEventToFixture.ps1    turn a captured event into a fixture JSON
  sigma/                              25 Sigma v2 rules (uuid4 ids)
  kql/                                one Sentinel/Defender query per rule
  tests/
    generate_fixtures.py              regenerates all synthetic fixtures
    fixtures/<rule>/positive.json     synthetic or a real capture, marked
    fixtures/<rule>/negative.json
    test_pack.py                      rule/fixture/KQL contract checks
  README.md
  LAB-CHECKLIST.md                    how the lab wave captures real fixtures
```

## Quick start

On CA01, elevated:

```powershell
.\scripts\Get-AdcsAuditReadiness.ps1
# default lab state: 4898/4899/4900 report No, 5136 reports Yes only if DC auditing is on

.\scripts\Enable-AdcsAudit.ps1 -WhatIf      # review the writes
.\scripts\Enable-AdcsAudit.ps1 -RestartService
.\scripts\Get-AdcsAuditReadiness.ps1 -Json | Out-File readiness-after.json -Encoding utf8

.\scripts\Test-AdcsTemplateAudit.ps1 -TemplateName 'ADCS-Audit-Test' `
    -CAComputerName CA01 -DCComputerName DC01 -TimeoutSeconds 120
```

The enabler writes `adcs-audit-state.json` next to itself. Restore with:

```powershell
.\scripts\Enable-AdcsAudit.ps1 -Rollback -RestartService
```

`Test-AdcsTemplateAudit.ps1` modifies AD. It refuses the well-known default
templates unless `-Force` is passed. Point it at a disposable clone.

## Rule index

All rules are `status: experimental`, carry `falsepositives`, and reference the
research file they came from. Event IDs are the ones the rule selects.

| Rule | ESC / theme | Events | Telemetry prerequisite |
|---|---|---|---|
| `adcs_esc1_request_san_attribute` | ESC1, ESC6 request shape | 4886 | CA AuditFilter nonzero + Certification Services auditing |
| `adcs_esc1_esc3_issued_with_supplied_san` | ESC1, ESC3 issuance | 4887 | same as above; Subject/Requester comparison is in the KQL. The ESC3 on-behalf-of path carries no SAN text: see `adcs_esc3_on_behalf_of_4887` |
| `adcs_esc2_any_purpose_eku_template` | ESC2 | 4898, 4899 | above plus `EDITF_AUDITCERTTEMPLATELOAD` (0x200000) |
| `adcs_esc4_template_attribute_modified` | ESC4 | 5136 | Directory Service Changes auditing |
| `adcs_esc4_template_security_updated` | ESC4 DACL | 4900 | CA audit + 0x200000; not real time |
| `adcs_esc5_pki_object_modified` | ESC5 | 5136 | Directory Service Changes auditing |
| `adcs_esc6_editflags_modified` | ESC6, ESC16 | 4657, 4891 | 4657: Registry auditing + SACL on the CertSvc key; 4891: CA audit |
| `adcs_esc3_esc7_ca_role_change` | ESC3, ESC7, cover-up | 4882, 4885, 4890 | CA AuditFilter + Certification Services auditing |
| `adcs_esc3_on_behalf_of_4887` | ESC3 on-behalf-of issuance | 4887 | CA AuditFilter + Certification Services auditing; the Subject-versus-Requester comparison is in the KQL |
| `adcs_esc8_web_enrollment_ntlm` | ESC8 | 4887 | CA audit; IIS logs for source confirmation |
| `adcs_esc11_icpr_enrollment_ntlm` | ESC11 | 4887 | CA audit; 4887 on 20348 carries no `DCOMorRPC` or `AuthenticationService`, so the rule keys on the `Attributes` rendering (`CertificateTemplate:` with no `ccm:` or `ProxyURI:`) |
| `adcs_esc13_oid_to_group_link` | ESC13 | 5136 | Directory Service Changes auditing; value-added writes only (`%%14674`, measured R1 item 38) |
| `adcs_esc14_altsecurityidentities_modified` | ESC14 | 5136 | Directory Service Changes auditing + object SACL; value-added writes (`%%14674`) |
| `adcs_esc15_application_policies_request` | ESC15 | 4886 | CA audit + a collector that renders request attributes |
| `adcs_esc16_disableextensionlist_modified` | ESC16 (OID **added** to the list) | 4657 | Registry auditing + SACL on the PolicyModules key, with Old/New value logging |
| `adcs_esc17_server_auth_to_user` | ESC17 | 4886, 4887 | CA audit + a collector that renders request attributes (`SAN:dns=`); EKU confirmed against the issued certificate |
| `adcs_template_flags_is_ca` | H1/H2: `flags` 0x80, 0x800, 0x1000 and `pKIKeyUsage` keyCertSign | 5136 | Directory Service Changes auditing + object SACL on the template |
| `adcs_template_enrollment_flag_no_security_extension` | Certifried / ESC16 variant | 5136 | Directory Service Changes auditing |
| `adcs_request_legacy_attributes` | `certfile`, `cdc`, `rmd`, `CertificateUsage`, `ValidityPeriod` | 4886, 4887 | CA audit; only useful with 0x200000 if you also want template context |
| `adcs_golden_certificate_unrecorded_serial` | Golden certificate (correlation seed) | 4768 | Kerberos Authentication Service auditing + PKINIT certificate fields |
| `adcs_shadow_credentials_keycredentiallink` | Shadow Credentials | 5136 | Directory Service Changes auditing + object SACL on the target account |
| `adcs_ca_key_backup` | CA key theft / golden certificate | 4876, 4877, 5058 (7045 branch in the KQL) | CA audit + Audit Other System Events; the caller and the process discriminate, never Operation/KeyType (measured R1 item 39) |
| `adcs_kdc_cert_mapping_events` | KDC strong-certificate-binding diagnostics (informational) | 39, 40, 41 (System log) | none: the KDC writes them on any PKINIT attempt; validate the provider column rendering first (measured R1 item 16) |
| `adcs_esc9_esc10_identity_swap` | ESC9, ESC10 | 5136, 4657 | DS Changes + object SACL; Registry SACL on the Schannel key |
| `adcs_esc9_esc10_upn_change_4738` | ESC9, ESC10 (fallback without DS Change auditing) | 4738 | Account management auditing only |

## Rules that depend on telemetry most estates do not have

In rough order of how often the prerequisite is missing:

1. **4898/4899/4900 rules** (`adcs_esc2_any_purpose_eku_template`,
   `adcs_esc4_template_security_updated`). They need
   `EDITF_AUDITCERTTEMPLATELOAD`. The readiness script reports this as No on a
   default CA, and the enabler is the fix. Even enabled, 4899/4900 are not
   real time: they fire on the next template load and are lost on a CA restart
   first.
2. **4657 rules** (`adcs_esc6_editflags_modified`,
   `adcs_esc16_disableextensionlist_modified`, the Schannel branch of
   `adcs_esc9_esc10_identity_swap`). They need Registry auditing plus a SACL
   on the specific key. A SACL on `PolicyModules` does not cover the Schannel
   key and vice versa.
3. **5058** (`adcs_ca_key_backup`). Reworked on R1 item 39: Operation
   (`%%2458`) and KeyType (`%%2499`) do NOT discriminate, because the
   CertSvc start, a local `certutil -backupKey` and `certipy ca -backup`
   all log the same pair. The caller does, for a local export: a human
   account (measured: `CA01\Administrator`, record 12076,
   `ClientProcessId` 2808) opening the machine key is a console-driven
   `certutil -backupkey`. The process does, for a remote
   export: a machine-account 5058 whose `ClientProcessId` is not certsrv is
   certipy's remote backup (it opens the key twice within a second); the
   certsrv PID comes from a 4688 join in the KQL, or from timing against
   the CertSvc start. `certipy ca -backup` also installs a service, so it
   leaves a 7045 with the certutil command line in the ImagePath (System
   log; the branch lives in the KQL). 4876/4877 still fire only for a
   backup that includes the CA database or logs, and a key-only backup
   produces none. 5061 carries no `ClientProcessId` and is not selected.
   Real fixtures for all three shapes are in the rule's fixture folder:
   console export (record 12076, PID 2808), certipy remote backup (record
   12115, PID 4560) and CertSvc start (record 12202, PID 2284, certsrv).
   Item 39's prose still names the superseded first fixture (record 12950,
   PID 4556), which was a CertSvc start, not a backup.
4. **5136 rules** (`adcs_esc4_template_attribute_modified`,
   `adcs_esc5_pki_object_modified`, `adcs_esc13_oid_to_group_link`,
   `adcs_esc14_altsecurityidentities_modified`,
   `adcs_shadow_credentials_keycredentiallink`, `adcs_template_flags_is_ca`,
   `adcs_template_enrollment_flag_no_security_extension`,
   `adcs_esc9_esc10_identity_swap`). They need Directory
   Service Changes auditing on the DCs. Off by default in many estates, and
   the event lands on the DC that processed the write, not necessarily the one
   you query. They **also** need an object SACL (on the object or on its class)
   for the audited attribute: DS Change auditing alone does not make a write
   generate 5136, so a 5136 rule can be silently dead with auditing reportedly
   on. `adcs_esc9_esc10_upn_change_4738` is the fallback for estates with only
   account management auditing.
5. **`adcs_esc15_application_policies_request`**. Depends on the collector
   rendering the raw request attributes. The native 4886 event does not
   reliably expose the CSR extension OID, so the rule is a no-op on a plain
   Windows event forwarder.
6. **`adcs_golden_certificate_unrecorded_serial`**. Low level on purpose. It
   matches every PKINIT logon with certificate data. It only becomes a
   detection when the KQL anti-join against the CA issuance inventory runs on
   the certificate **thumbprint plus issuer**; Sigma cannot do that
   comparison. The serial join is the secondary signal, because a
   `certipy forge -template` clones the serial and the key of the certificate
   it was built from (retest R1 item 46), so a serial-only reconcile misses
   the forgery.

## Sigma and KQL notes

- Sigma ids are uuid4 and unique. `sigma check` reports 0 errors and 0
  condition errors, with 2 low-severity `NumberAsStringIssue` notes on the
  captured 4887 fixtures (`Disposition: '3'`); re-checked 03/12/2026 with
  sigma-cli.
- Tactic tags use the ATT&CK v19 names (`attack.credential-access`,
  `attack.defense-impairment`, `attack.privilege-escalation`). `T1562.002` is
  not present in the v19 data used by the validator, so it is not used.
- Sigma cannot compare two fields in one event (`Subject` vs `Requester`) or
  check membership in an external database. Those live in the KQL files, which
  is why every rule has a KQL companion even when the Sigma rule is a seed.
  The ESC1 SID-extension mismatch is in the same category: 4886/4887 do not
  expose the issued SID extension, so the check is a 4768/PAC and certificate
  inventory comparison, not a Sigma string match.
- KQL uses `SecurityEvent` with 4886/4887/4898/4899/4657/4768 fields taken
  from `AdditionalFields`, and 5136 fields as top-level columns. This mapping
  is environment dependent and is the first thing to validate in the lab. The
  fixture JSON uses raw Windows XML `Data` names.
- The `flags` and `msPKI-Enrollment-Flag` KQL files decode the bitmask with
  `binary_and`. The Sigma rules intentionally flag any change instead of trying
  to match decimal bit combinations. `adcs_template_flags_is_ca` follows the
  same split for `pKIKeyUsage`: Sigma alerts on the write, the KQL decodes byte
  0 and reports `keyCertSign`.
- `OperationType` on 5136: `%%14674` is Value Added and `%%14675` is Value
  Deleted, measured on DC01 (retest R1 item 38, records 17375/17378). A
  single-value replace emits the delete of the old value plus the add of the
  new one. `%%14676` is not an operation type: it is the `DSType` value
  ("Active Directory Domain Services") in every 5136. The add-half rules
  (UPN in `adcs_esc9_esc10_identity_swap`,
  `altSecurityIdentities` in `adcs_esc14_altsecurityidentities_modified`,
  `msDS-KeyCredentialLink` in `adcs_shadow_credentials_keycredentiallink`,
  `msDS-OIDToGroupLink` in `adcs_esc13_oid_to_group_link`, and the
  template-attribute rules `adcs_esc4_template_attribute_modified`,
  `adcs_template_flags_is_ca`,
  `adcs_template_enrollment_flag_no_security_extension`) filter on
  `%%14674`; the delete half is cleanup or the restore, not the attack
  primitive. The KQL companions of those four rules apply the same
  `OperationType == "%%14674"` filter, so a rule and its query do not drift.

## Fixtures and tests

Fixtures are shaped after the Windows event XML. 19 of the 25 rules carry at
least one **real capture** (`"synthetic": false`, `captured` set, record ID in
the note). The remaining ones are synthetic and marked:

```json
{ "synthetic": true, "rule": "<rule>", "kind": "positive", "captured": null, "event": { ... } }
```

Validate:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
sigma check sigma/
pytest -q tests/
```

The pytest suite checks metadata, uuid4 uniqueness, KQL presence, fixture
presence, the synthetic marker, and that each positive fixture uses an event
ID the rule declares. It does not evaluate detection logic: pySigma conversion
would be needed for that, and the fixtures are for humans and for the lab
replacement.

A rule with two detection branches can carry an extra positive fixture next to
`positive.json` (for example
`fixtures/adcs_template_flags_is_ca/positive_keyusage.json`, the `pKIKeyUsage`
half of the H1 write). Extras are written by `generate_fixtures.py` from the
case's `extras` dict and are `synthetic: true` until the lab replaces them;
the CA key backup and KDC mapping rules carry real captured extras
(`positive_certipy_backup.json`, `positive_39.json`, `positive_40.json`).
The pytest contract only requires the `positive`/`negative` pair.

## Replacing fixtures with real events

The lab wave captures on CA01 and DC01. A captured event is converted with:

```powershell
.\scripts\Convert-AdcsEventToFixture.ps1 -RecordId 123456 `
    -Rule adcs_esc4_template_attribute_modified -Kind positive `
    -OutFile .\tests\fixtures\adcs_esc4_template_attribute_modified\positive.json
```

It sets `"synthetic": false`, records the capture time, and flattens the XML
`Data` elements to the same keys the synthetic fixtures use. `LAB-CHECKLIST.md`
lists the reproduction for each rule.

## PowerShell status

The scripts are written for Windows PowerShell 5.1 and PowerShell 7. They
were first executed on CA01 and DC01 in wave 2A (`lab/build-log.md` (lab notes, not published), Wave 2A
section 6): four bugs fixed in place (CA policy-module discovery, the policy
path, RootDSE binding on a member server, SACL reads without an `AD:` drive),
plus `Enable-AdcsAudit.ps1 -DirectoryOnly` for the DC half. Measured
before/after on CA01: `EditFlags` 1114446 -> 3211598, `AuditFilter` absent ->
127. On CA01 the SACL read still fails without `SeSecurityPrivilege`, and the
readiness report says so. Known dependencies: the ActiveDirectory
module for the SACL check and the test harness, `auditpol.exe`, and elevation
for SACL reads and registry writes.

## 5136 latency (measured 10/12/2026, R4-tools row 63)

A disposable `ADCS-Audit-Test` template was cloned from User, left unpublished
and without enrollment grants. The inherited container SACL (Everyone,
WriteProperty, Success+Failure) applied. A single `displayName` write and its
exact restore produced matching 5136 pairs:

| Write | LDAP duration | 5136 TimeCreated lag | First observation (1 s poll) |
|---|---|---|---|
| set marker | 29 ms | ~10.6 s | 12.4 s (poll 11) |
| restore original | <30 ms | ~9.9 s | ~12 s |

Each replace emitted %%14675 (Value Deleted, old value) and %%14674 (Value
Added, new value). No 4899 on CA01 (template not published, no enrollment).
Evidence: `evidence/05-retests/r4-tools/63/`.

Caveats: single DC (20348.587), NEM tuning (1 vCPU), local query. The ~10 s
lag is the write-to-event-log-appearance time on this lab DC. It includes the
DS audit pipeline delay, not replication. It does not apply to multi-DC
forests, remote SIEM collectors, or 4899 (which depends on a subsequent
template load on the CA).
