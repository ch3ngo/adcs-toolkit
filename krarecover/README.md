# krarecover

AD CS key archival automation. Tool T8 for hypothesis H12 in
`research/new-attack-surface.md` (lab notes, not published): the two-role Microsoft key recovery model minus
the parts that require the GUI.

- **Retrieve** an archived key blob with `certutil -getkey <id> <blob>.p7`
  (Certificate Manager / `Issue and Manage Certificates` role).
- **Decrypt** it with `certutil -recoverkey <blob>.p7 <out>.pfx` (Key Recovery
  Agent certificate and private key).
- **Audit** the two inputs to the chain: which CA database requests carry an
  archived key, and who can write to `CN=KRA` (the ESC5 sub-case).

Status, updated 03/12/2026: module and parser covered by 23 Pester tests on mocked
certutil, offline KRA container JSON and binary security descriptors. Live run:
wave 3 block 10 (03/12/2026) against `lab.local` exposed a KRA SD parsing failure;
wave 3 block 11 fixes it and adds an explicit audit status. See `results/h12.md` (lab notes, not published)
for the measured role matrix and error texts.

On 10/12/2026, the fixed parser decoded both live DACLs returned for the
KRA container and its only immediate child. This was a scoped parser
check, not a rerun of the full wrapper or its alternate acquisition paths.

## Live-run fixes (wave 3 block 10, 03/12/2026)

1. **certutil -out column spelling.** Server 2022 rejects the dotted schema
   form (`Request.RequestID`) with `0x80070057`; the enumeration and
   `Get-CaRequestInfo` use short names now.
2. **-getkey search token.** A bare request ID is parsed as a serial-number
   prefix and fails with `0x80070103 ERROR_NO_MORE_ITEMS`; the recovery
   loop now tries serial, requester name, then the raw ID.
3. **-recoverkey is local.** Passing `-config` makes certutil refuse with
   "Unexpected -config option"; the prefix was removed.
4. **-f on recoverkey**, so a leftover target PFX does not fail the run
   (`0x80070050 ERROR_FILE_EXISTS`).
5. **Get-KraContainer fails loudly** when RootDSE gives no configuration NC
   (a credentialless bind on a member server silently audited an empty
   container). Pass `-Server <dc>` and run as a domain account.
6. Unattended runs must pass `-OutPfxPassword`, otherwise certutil prompts
   for the new PFX password on an invisible console and wedges.

## Live-run note and fix (wave 3 block 11, 03/12/2026)

The block 10 run printed `"SuspiciousCount": 0` for `CN=KRA` while stderr showed
`Could not parse the security descriptor ... Value cannot be null. Parameter
name: binaryForm`. `DirectoryEntry` had projected `nTSecurityDescriptor` as a
`System.__ComObject`, the `[byte[]]` cast threw
`ConvertToFinalInvalidCastException`, and the object went into the report with
an empty ACE list. Zero suspicious ACEs meant "not checked", not "clean".

Fix:

- `Get-KraSecurityDescriptorBinaryForm` reads the descriptor through
  `DirectoryEntry.ObjectSecurity`, then the property cache (byte[] or SDDL),
  then a base-scope `DirectorySearcher` with `SecurityMasks` owner + group +
  DACL. That last path sets the SD flags control, so a restricted read still
  returns bytes.
- `ConvertFrom-KraSecurityDescriptor` parses with
  `[System.DirectoryServices.ActiveDirectorySecurity]` +
  `SetSecurityDescriptorBinaryForm`, falls back to
  `CommonSecurityDescriptor`, then to a managed self-relative parser (the
  Linux/CI path).
- Every object carries `Status` (`Parsed`, `Unreadable`, `Error`) and
  `SecurityError`. The report adds `AuditStatus` (`Complete` or `Incomplete`),
  `AuditComplete`, `Clean`, `ParsedCount`, `UnreadableCount`, `ErrorCount` and
  `UnparsedCount`. `Clean` is true only when every object parsed and nothing
  was flagged.
- `Get-KraContainer -Strict` throws when any object is `Unreadable` or `Error`.
  Without `-Strict` it writes a warning naming the unchecked objects. Use
  `-Strict` in unattended runs and in the lab acceptance test.

A null DACL is reported as an Everyone `GenericAll` ACE rather than as an empty
ACE list, for the same reason: an unreadable or permissive descriptor must not
look clean.

## Install

Runs on Windows PowerShell 5.1 or PowerShell 7 on the CA, or on any admin
workstation with `certutil` and line of sight to the CA.

```powershell
Import-Module .\krarecover.psd1 -Force
Get-Command -Module krarecover
```

Tests run anywhere with portable PowerShell 7 and Pester 5:

```sh
pwsh -NoProfile -Command "Invoke-Pester -Path ./tests/krarecover.Tests.ps1 -Output Detailed"
pwsh -NoProfile -File tests/ast-parse.ps1
```

## Recover one request

```powershell
$pfxPw = Read-Host -AsSecureString
Invoke-KraRecover -RequestId 7 `
    -KraPfx C:\lab\kra\kra.pfx -KraPfxPassword $pfxPw `
    -OutDir C:\lab\recovered -CaConfig 'CA01\LAB-CA01-CA' -PassThru
```

Writes `C:\lab\recovered\7.pfx` and `krarecover-<ddMMyyyy-HHmmss>.csv` with
exactly the spec columns:

```
RequestID,Requester,Template,Serial,Recovered,Error
```

`Recovered` is `Y` or `N`. On failure `Error` holds the flattened certutil text
(`getkey: ...` or `recoverkey: ...`), which is the publishable artefact from
the acceptance test. The KRA PFX is imported to `Cert:\CurrentUser\My` for the
duration of the run and removed afterwards unless it was already installed;
pass `-KraThumbprint` to use an installed KRA certificate and skip the import
entirely. Blobs in the temp folder are deleted unless `-KeepBlobs`.

## Recover everything

```powershell
Invoke-KraRecover -All -KraPfx C:\lab\kra\kra.pfx -KraPfxPassword $pfxPw `
    -OutDir C:\lab\recovered -CaConfig 'CA01\LAB-CA01-CA'
```

`-All` feeds from `Get-ArchivedKeyRequests`. Note that `-getkey` only works for
requests the current account may read as a certificate manager: a `ManageCA`
holder who is not an officer gets a permission error, which is exactly the
first half of the H12 question and is recorded in the CSV rather than thrown.

## Enumerate requests with archived keys

```powershell
Get-ArchivedKeyRequests -CaConfig 'CA01\LAB-CA01-CA' |
    Format-Table RequestID, Requester, Template, Serial, NotAfter
```

Primary attempt restricts server side on `Request.KeyRecoveryHashes`. The exact
restriction syntax for a string column is not documented for current certutil
builds, so the function automatically falls back to an unrestricted `-view`
and filters locally on the `Key Recovery Agent Hashes` column. `-NoServerSideFilter`
skips the fast path. `Get-CaRequestInfo -RequestId N` reads the four metadata
fields for a single row.

## Audit the KRA container

```powershell
Get-KraContainer -SaveBaseline C:\lab\kra-baseline.json -Strict
Get-KraContainer -Baseline C:\lab\kra-baseline.json -Strict
```

Each object is reported with its certificates (subject, thumbprint, notBefore,
notAfter, expired), its `Status`, and every ACE that grants a non-default
principal `GenericAll`, `GenericWrite`, `WriteDacl`, `WriteOwner`,
`WriteProperty`, `CreateChild` or `DeleteChild`. Default principals (SYSTEM,
Administrators, Domain Admins, Enterprise Admins, Domain Controllers, all
domains) are not flagged. `-FromJson` reads a dump instead of LDAP:

```json
{ "container": "CN=KRA,...", "objects": [ { "cn": "...", "objectClass": [],
  "certificates": [ { "subject": "...", "thumbprint": "...", "notBefore": "...",
  "notAfter": "..." } ],
  "aces": [ { "principal": "LAB\\alice", "mask": 32, "aceType": "AccessAllowed",
  "inherited": true } ],
  "securityStatus": "Parsed", "securityError": null } ] }
```

`securityStatus` is optional on input and defaults to `Parsed`, so older dumps
still load. On a live run it is set from the descriptor parse and propagated to
`Objects[].Status`.

Read the verdict from `AuditStatus` and `Clean`, not from `SuspiciousCount`
alone:

| Field | Meaning |
| --- | --- |
| `Objects[].Status` | `Parsed`, `Unreadable` (no descriptor / access denied) or `Error` (bytes obtained, parse failed) |
| `AuditStatus` | `Complete` when every object parsed, otherwise `Incomplete` |
| `AuditComplete` | Boolean form of the same |
| `Verdict` | `Incomplete`, `Suspicious` or `Clean`; the field to quote |
| `Clean` | True only when `AuditComplete` and `SuspiciousCount` is 0 |
| `ParsedCount` / `UnreadableCount` / `ErrorCount` / `UnparsedCount` | Per-status counts; `UnparsedCount` is the number not checked |

The live path reads `userCertificate`, `cACertificate` and
`userSMIMECertificate` on each child, and obtains `nTSecurityDescriptor`
through `ObjectSecurity` or an SD-flags search before parsing it (see the
block 11 note). It never silently substitutes an empty ACE list. The
default-principal baseline is a starting point, not a verified inventory:
confirm it on the clean lab CA and pass `-DefaultPrincipal` for anything the
lab shows as legitimate.

## Lab setup helper

`Enable-KeyArchivalLab.ps1` issues the KRA certificate to Administrator,
registers it with the CA, duplicates `User` into `ESC-UserArchival` with
`msPKI-Private-Key-Flag` `0x1` (`CT_FLAG_REQUIRE_PRIVATE_KEY_ARCHIVAL`, MS-CRTD),
publishes it, and records every change in `C:\lab\kra\lab-state.json` for
`-Rollback`. Report mode is the default; `-Execute` is required to change
anything.

```powershell
.\Enable-KeyArchivalLab.ps1
.\Enable-KeyArchivalLab.ps1 -Execute -KraPfxPassword $pfxPw -RestartCa
.\Enable-KeyArchivalLab.ps1 -Rollback -Execute
```

## UNVERIFIED, to settle in the lab

1. **Restriction syntax** for the archival column. The column is
   `Request.KeyRecoveryHashes` ("Key Recovery Agent Hashes"), confirmed in
   MS-CSRA 3.1.1 and the CA database schema; whether
   `-restrict "Request.KeyRecoveryHashes>0"` is accepted on current certutil is
   not. The local-filter fallback is the reliable path and is tested.
2. **`-out` column identifiers. Settled live (03/12/2026):** Server 2022
   rejects the dotted schema spelling (`Request.RequestID`) with
   `0x80070057`; the tool now passes short names. See "Live-run fixes" 1.
3. **`certutil -recoverkey` without `-p`. Settled live (03/12/2026):**
   certutil prompts for the PFX password on the console, which wedges an
   unattended run; pass `-OutPfxPassword`. See "Live-run fixes" 6.
4. **Adding a KRA certificate by registry.** The documented path is
   `ICertAdmin2::SetCAProperty` (`CR_PROP_KRACERT`, `CR_PROP_KRACERTUSEDCOUNT`)
   or the Recovery Agents page in `certsrv.msc`; the `KRACertCount` /
   `KRACertHash` values are documented as Windows Server 2003-era settings and
   are present in later default dumps. `-AttemptRegistryKra` is therefore
   opt-in and verified through `certutil -CAInfo kracount`, not assumed.
5. **Template duplication by AD copy.** `New-ArchivalTemplate` copies
   attributes and allocates the next OID under the dominant template OID
   prefix. AD may reject attribute combinations that the Certificate Templates
   MMC sets implicitly; the script reports the failure and the MMC duplicate
   remains the fallback.
6. **KRA certificate auto-enrollment.** `New-KraCertificate` assumes the KRA
   template is published and enrollable by Administrator, with
   `Get-Certificate` present. A manager-approval requirement is handled by a
   single `certutil -resubmit`, not by an approval loop.
7. **Event 4883 / 4893** correlation is not implemented; the event text is a
   detection hook, not an input to this tool.

## Files

| File | Purpose |
| --- | --- |
| `krarecover.psm1` / `.psd1` | Module: recover, enumerate, KRA container audit |
| `Enable-KeyArchivalLab.ps1` | CA01 lab setup and rollback |
| `tests/krarecover.Tests.ps1` | 23 Pester tests, certutil mocked |
| `tests/ast-parse.ps1` | AST parse gate for every PowerShell file |
| `tests/fixtures/` | certutil -view output, KRA container JSON |
| `LAB-CHECKLIST.md` | CA01 run book and acceptance test |
