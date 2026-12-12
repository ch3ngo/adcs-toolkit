# Lab checklist: capture real fixtures

For the lab wave. CA01 is `10.0.0.11`, DC01 is `10.0.0.10`, domain
`lab.local`. Nothing in this file was run from the detections block: the scripts
and fixtures are unvalidated against Windows until this checklist is executed.
Run it after the lab build is stable, on a snapshot you can revert.

Rules of the lab that matter here:

- Snapshot CA01 and DC01 before any SACL, ACL, NTAuth, template or key backup
  step. NTAuth and key backup are the two that are painful to undo by hand.
- Record the OS build of both hosts. The series quotes build numbers next to
  every event screenshot.
- Capture the raw event with `Get-WinEvent`, not a screenshot alone. The
  fixture must keep a machine-readable copy.
- One capture per rule, positive and negative. Re-run the pytest contract at
  the end with the fixtures replaced.

## 0. Preconditions

On CA01 and DC01, elevated PowerShell:

```powershell
$PSVersionTable.PSVersion
[System.Environment]::OSVersion.Version
Get-ComputerInfo | Select-Object WindowsProductName, OsBuildNumber, CsName
```

Have available:

- A disposable template. Clone `User` as `ADCS-Audit-Test` (or reuse the
  `ESC4-Template` from the ESC4 lab). Do not point the harness at `User`.
- Certipy 5.1.0 or later on the attack host, and the patched build from the
  tooling block for the request-attribute tests.
- A normal machine enrollment source (SRV01 or DC01) for negative fixtures.

## 1. Baseline readiness on CA01

```powershell
cd C:\adcs\detections
.\scripts\Get-AdcsAuditReadiness.ps1 -Json | Out-File .\readiness-baseline.json -Encoding utf8
.\scripts\Get-AdcsAuditReadiness.ps1
```

Expected on a default build:

- `EDITF_AUDITCERTTEMPLATELOAD (0x200000): NOT SET`
- `AuditFilter: 0`
- 4886 through 4900: `No`
- 5136: `No` unless Directory Service Changes auditing was enabled
- 4657: `No` or `Partial`, SACL unreadable or absent
- 4768: depends on Kerberos Authentication Service auditing
- 39/40/41: `Yes`, because they are System log events and not audit gated

Record the actual table in the post. If 4886 already reports `Yes` on the
baseline, the CA audit tab was configured in the build and the "default state"
claim in the post has to change.

## 2. Enable and verify, CA01

```powershell
.\scripts\Enable-AdcsAudit.ps1 -WhatIf
.\scripts\Enable-AdcsAudit.ps1 -RestartService
.\scripts\Get-AdcsAuditReadiness.ps1
```

Expected:

- EditFlags gains 0x200000. `certutil -getreg policy\EditFlags` shows the same
  decimal as the JSON state file.
- AuditFilter becomes 127 (or keeps higher bits).
- auditpol shows Success and Failure for Certification Services, Directory
  Service Changes, Kerberos Authentication Service, Registry and Other System
  Events. Localized builds will show localized names; note the locale.
- 4898/4899/4900 report `Yes` after the restart.
- 4657 still `Partial`: the key SACL is a separate step (section 3).

Test rollback once, then re-enable:

```powershell
.\scripts\Enable-AdcsAudit.ps1 -Rollback -RestartService
.\scripts\Get-AdcsAuditReadiness.ps1
.\scripts\Enable-AdcsAudit.ps1 -RestartService
```

Record whether rollback restored the exact prior decimal values.

## 3. Directory and registry prerequisites, DC01

```powershell
auditpol /get /subcategory:"Directory Service Changes"
auditpol /get /subcategory:"Kerberos Authentication Service"
auditpol /get /subcategory:"Registry"
auditpol /get /subcategory:"Other System Events"
```

If Directory Service Changes is off, enable it in Default Domain Controllers
Policy (or locally for the test) and `gpupdate /force`. Then confirm:

- 5136 lands on the DC that processed the write. `Test-AdcsTemplateAudit.ps1`
  pins the write with `-Server` for this reason. If you write through DC02 and
  query DC01, the event is absent.
- 4662 is optional for this pack. If you want it, set a SACL on
  `CN=Certificate Templates` for Everyone with Write, Delete, WriteDacl,
  WriteOwner, and note the GUIDs.
- 4657 needs a SACL on
  `HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA>\PolicyModules`
  (ESC16) and on
  `HKLM\SYSTEM\CurrentControlSet\Services\Schannel` (ESC10). Do them
  separately and capture each.
- Capture the SACL bytes or SDDL so the post can show exactly what was set:
  `(Get-Acl -Path <path> -Audit).Sddl`.

On CA01, confirm the readiness script now reports 4657 as `Partial` and the
PolicyModules SACL as present.

## 4. Latency test (the number the posts need)

On a host with RSAT (CA01 is fine), elevated:

```powershell
.\scripts\Test-AdcsTemplateAudit.ps1 -TemplateName 'ADCS-Audit-Test' `
    -CAComputerName CA01 -DCComputerName DC01 -TimeoutSeconds 120
```

Expected: 4 assertions, 4899 and 5136 for the displayName change and for the
flags change. The script restores both attributes in `finally`; verify the
template values afterwards.

Run it three times and record, per event and per change type:

| Run | Change | 4899 latency (s) | 5136 latency (s) | Notes |
|---|---|---|---|---|
| 1 | displayName | | | |
| 2 | flags (0x2) | | | |
| 3 | displayName | | | |

If 4899 never arrives, check in this order: EditFlags bit, certsvc restarted
after the bit, Certification Services audit enabled, the enrollment trigger
actually reached the CA (`certreq` output), and the template name in the
request matches. If 5136 never arrives: DS Changes audit, the DC queried is
the DC written through, and the object is in the Configuration NC.

Record whether the CA logged 4898 (template load) before 4899 in the flags
change, and whether 4900 appears for a DACL edit (not part of this harness).

## 5. Capture the positive fixture per rule

Helper to find and export a record:

```powershell
$ev = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4887; StartTime=(Get-Date).AddMinutes(-10)} |
      Sort-Object TimeCreated -Descending | Select-Object -First 1
$ev | Select-Object TimeCreated, Id, RecordId, MachineName | Format-List

.\scripts\Convert-AdcsEventToFixture.ps1 -RecordId $ev.RecordId `
    -Rule adcs_esc1_esc3_issued_with_supplied_san -Kind positive `
    -OutFile .\tests\fixtures\adcs_esc1_esc3_issued_with_supplied_san\positive.json
```

Then compare the JSON to the rule and to the synthetic fixture. If a field
name differs from the fixture (for example `AttributeLDAPDisplayName` becomes
`AttributeLDAPDisplayName` only in some collectors), keep the raw name in the
fixture and update the KQL mapping, not the other way round.

Reproduction per rule:

| Rule | Action in the lab | Event to capture |
|---|---|---|
| `adcs_esc1_request_san_attribute` | `certipy req -u alice -p '<pw>' -ca LAB-CA01-CA -template User -upn administrator@lab.local` | 4886 at request time |
| `adcs_esc1_esc3_issued_with_supplied_san` | same request, capture the issuance | 4887 |
| `adcs_esc2_any_purpose_eku_template` | clone a template, add EKU 2.5.29.37.0, publish, enroll once | 4899 (and 4898) |
| `adcs_esc4_template_attribute_modified` | `certipy template -u alice -p '<pw>' -template ESC4-Template -write-default-configuration` | 5136 on the template object |
| `adcs_esc4_template_security_updated` | change the template DACL (grant alice Enroll or Write) | 4900 after the next load |
| `adcs_esc5_pki_object_modified` | add a lab rogue CA certificate to NTAuthCertificates, then remove it | 5136 on `CN=NTAuthCertificates` |
| `adcs_esc6_editflags_modified` | `certutil -setreg policy\EditFlags +0x40000` then restart | 4891; 4657 if the SACL is set |
| `adcs_esc3_esc7_ca_role_change` | `certipy ca -u alice -p '<pw>' -ca LAB-CA01-CA -add-officer alice` | 4882 and 4890 |
| `adcs_esc8_web_enrollment_ntlm` | relay a machine account to `http://CA01/certsrv/certfnsh.asp` | 4887 with NTLM and a `$` requester |
| `adcs_esc11_icpr_enrollment_ntlm` | relay to the ICPR endpoint (135 plus dynamic port) | 4887 whose `Attributes` carry `CertificateTemplate:` with no `ccm:` (the ICPR rendering) |
| `adcs_esc13_oid_to_group_link` | link a lab OID to a lab group (Certipy OID support or ADSI) | 5136 on `msDS-OIDToGroupLink` |
| `adcs_esc14_altsecurityidentities_modified` | `Set-ADUser bob -Add @{altSecurityIdentities='X509:<I>...<S>...'}` | 5136 `altSecurityIdentities` |
| `adcs_esc15_application_policies_request` | send a request with the Application Policies extension (patched tooling block) | 4886 with the OID or `ApplicationPolicies` in Attributes |
| `adcs_esc16_disableextensionlist_modified` | `certutil -setreg policy\DisableExtensionList -1.3.6.1.4.1.311.25.2`, restart | 4657 on the PolicyModules value |
| `adcs_esc17_server_auth_to_user` | enroll `WebServer` as alice | 4886 and 4887 |
| `adcs_template_flags_is_ca` | set template `flags` to 0x80 (H1), then 0x1000 (H2) | 5136 on `flags` |
| `adcs_template_enrollment_flag_no_security_extension` | set `msPKI-Enrollment-Flag` 0x80000 | 5136 on the enrollment flag |
| `adcs_request_legacy_attributes` | `req --attribute certfile=...`, `cdc=0`, `rmd=0` with the patched Certipy | 4886 with the raw string in Attributes |
| `adcs_golden_certificate_unrecorded_serial` | backup the CA key (database excluded), forge, `certipy auth` | 4768 with certificate fields; 4876/4877 absent, 5058 present |
| `adcs_shadow_credentials_keycredentiallink` | `certipy shadow auto -account bob` as alice | 5136, then 4768 within minutes |
| `adcs_ca_key_backup` | run a key-only backup, then a database backup | 5058 for the first; 4876/4877 for the second |
| `adcs_esc9_esc10_identity_swap` | set alice's UPN to a value without a domain; separately set CertificateMappingMethods | 5136; 4657 on the Schannel value |
| `adcs_esc3_on_behalf_of_4887` | request an enrollment-agent certificate as alice (the agent template needs a `mail` attribute on the agent), then request a User certificate on behalf of bob with the agent certificate (R1 item 9) | 4887 with Requester `LAB\alice` and Subject `CN=bob` |
| `adcs_kdc_cert_mapping_events` | one certificate per condition: no SID extension, a SID-mismatched forged certificate, and a certificate predating its account; authenticate once per StrongCertificateBindingEnforcement state (R1 item 16) | 39/40/41 in the System log, provider `Microsoft-Windows-Kerberos-Key-Distribution-Center`; no 4768 on refusal |

Keep the order: 4886/4887 captures are cheap, the destructive ones (NTAuth,
key backup, database row deletion) come last and each starts from a snapshot.

## 6. Negative fixtures

Capture one normal event per rule where possible. Good negatives that exist
without extra work:

- `SRV01$` autoenrollment of the `Machine` template (4886/4887, Kerberos).
- A PKI admin editing `displayName` on a test template (5136, not in the
  attribute list).
- A password TGT for alice (4768 with no certificate block).
- A normal user key read (5058 with `KeyType: UserKey`).
- A CA database backup with the database included (4876/4877, still find the
  legitimate operator and record it as the expected false positive).
- AAD Connect or ADFS writing `msDS-KeyCredentialLink` if the lab has it;
  otherwise record that the filter is untested.

For rules that match every instance of an event (`4900`, `4882/4885/4890`),
the negative is a normal enrollment event (4887), not the same event ID. The
pytest allows that on purpose.

## 7. Replace and validate

After each capture:

```powershell
cd C:\adcs\detections
# edit the fixture only if the field names differ from the synthetic shape
pytest -q tests\
```

The pytest does not run on Windows unless Python and pytest are installed.
If they are not, copy the fixtures back to the analysis host and run the suite
there. Then:

```bash
sigma check sigma/
pytest -q tests/
```

Expected: 22 rules, 0 issues, 69 tests passing (or the same count after any
fixture is added).

## 8. What to record for the posts

- The readiness table before and after, and the exact EditFlags decimals.
- The 4899/5136 latency per change (min, median, max of the three runs).
- Whether 4898 precedes 4899, and whether a CA restart between the change and
  the enrollment loses the event (do this once, it is the caveat the posts
  need).
- Whether 4899 renders `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` literally in
  `NewTemplateContent` on the lab build (open question 12 in
  `lab-open-questions.md`).
- The exact `Attributes` rendering that separates ICPR from the certsrv web
  form (there is no `DCOMorRPC` field on 20348; measured: `ccm:<CA host>` on
  the web form, absent on ICPR).
- Whether a key-only backup produces 5058 and no 4876/4877, and what
  `KeyName`/`ClientProcessId` look like.
- Whether 5136 lands on the DC written through, and whether it replicates as
  another 5136 (it should not, replication is not a directory write in the
  same sense; confirm rather than assume).

## 9. Teardown

- Restore the template attributes (the harness does it; verify).
- Remove the test SACLs and the rogue NTAuth entry if one was added.
- Revoke or delete test certificates and remove the test template.
- Restore audit settings with `Enable-AdcsAudit.ps1 -Rollback -RestartService`
  unless the lab should keep them for later capture.
- Revert to the pre-test snapshot if any step left an unclear state.
