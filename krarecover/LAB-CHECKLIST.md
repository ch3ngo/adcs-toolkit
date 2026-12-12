# krarecover live checklist, lab.local

Run book for T8 / H12. Everything below is inside chengo's own lab. Snapshot
CA01 before section 4: the helper issues a certificate, edits AD and changes CA
registry state.

| Item | Value |
|---|---|
| Domain | `lab.local` |
| DC | `10.0.0.10` (DC01) |
| CA host | `10.0.0.11` (CA01) |
| CA name | `LAB-CA01-CA` |
| Admin | `Administrator` / `P@ssw0rd` |
| Low-priv user | `alice` / `P@ssw0rd` |
| Archival template | `ESC-UserArchival` (copy of `User`) |
| KRA template | `Key Recovery Agent` |
| Work directory | `C:\lab\kra` |

Acceptance for T8 is three observations:

1. A recovered PFX has the same public key as the certificate issued to alice.
2. An EFS file encrypted under that certificate decrypts with the recovered key.
3. Without a KRA certificate, recovery fails with a distinct, captured error
   string that can be quoted in the post.

## 0. Preconditions

- The lab CA is the one in `lab/lab-manifest.md` (lab notes, not published), enterprise, domain joined.
- `alice` exists and can log on to a domain-joined host (CA01 is enough).
- The tool tests pass on the workstation:

```sh
cd krarecover
pwsh -NoProfile -Command "Invoke-Pester -Path ./tests/krarecover.Tests.ps1 -Output Normal"
# expect: Tests Passed: 23, Failed: 0
```

- Snapshot CA01 (`VBoxManage snapshot CA01 take pre-krarecover` on the host).

## 1. Baseline: is any KRA configured?

On CA01, administrator:

```cmd
certutil -config CA01\LAB-CA01-CA -CAInfo kracount
certutil -config CA01\LAB-CA01-CA -CAInfo kraused
certutil -config CA01\LAB-CA01-CA -CAInfo kra
certutil -config CA01\LAB-CA01-CA -CAInfo xchg
certutil -getreg CA\KRACertCount
certutil -getreg CA\KRACertHash
certutil -getreg CA\KRAFlags
```

Record: expected `kracount` 0 on a fresh lab CA. `KRACertCount` present with 0,
`KRACertHash` present but empty, `KRAFlags` 0. If a KRA already exists, note it
and skip section 2 registration after re-checking with the helper.

Tool baseline:

```powershell
Import-Module C:\lab\krarecover\krarecover.psd1
Get-KraContainer -SaveBaseline C:\lab\kra\kra-baseline.json
```

Expect: one object per existing KRA (none on a fresh CA), no suspicious write
ACEs. Save the JSON as evidence.

## 2. Capture the no-KRA error before enabling anything

On CA01, Administrator, publish the archival template only, without a KRA:

```powershell
C:\lab\krarecover\Enable-KeyArchivalLab.ps1 -Execute -SkipTemplateCopy:$false -KraTemplateName 'Key Recovery Agent'
```

That run issues the KRA certificate but stops at registration, which is the
step that needs a KRA. To get the *enrollment* error, request the archival
template while `kracount` is still 0:

```cmd
certreq -new C:\lab\kra\alice-archival.inf C:\lab\kra\alice-archival.req
certreq -submit -config CA01\LAB-CA01-CA C:\lab\kra\alice-archival.req C:\lab\kra\alice-archival.cer
```

`alice-archival.inf`:

```ini
[NewRequest]
Subject = "CN=alice"
KeySpec = 1
KeyLength = 2048
Exportable = TRUE
MachineKeySet = FALSE
ProviderName = "Microsoft RSA SChannel Cryptographic Provider"
RequestType = CMC

[RequestAttributes]
CertificateTemplate = ESC-UserArchival
```

Record the exact `certreq`/CA error (expected class: the CA cannot archive
without a KRA certificate). This is evidence item E0. Also try the tool with no
KRA, which fails early and unambiguously:

```powershell
Invoke-KraRecover -RequestId 1 -OutDir C:\lab\recovered -CaConfig 'CA01\LAB-CA01-CA'
# expect: Provide -KraPfx ... or -KraThumbprint
```

## 3. Register the KRA certificate

Manual, documented path (`ICertAdmin2::SetCAProperty`, `CR_PROP_KRACERT`):

1. `certsrv.msc` on CA01, right-click `LAB-CA01-CA`, Properties.
2. Recovery Agents tab, Add, select the `Administrator` KRA certificate
   (EKU 1.3.6.1.4.1.311.21.6), Apply.

Or let the helper try the legacy registry path (UNVERIFIED on current
Windows) and verify:

```powershell
C:\lab\krarecover\Enable-KeyArchivalLab.ps1 -Execute -AttemptRegistryKra -RestartCa `
    -KraPfxPassword (Read-Host -AsSecureString)
certutil -config CA01\LAB-CA01-CA -CAInfo kracount      # expect 1
certutil -config CA01\LAB-CA01-CA -CAInfo kraused       # expect 1
certutil -config CA01\LAB-CA01-CA -CAInfo kra           # subject of the KRA cert
```

Record which path worked. If only the GUI worked, that is the answer for
UNVERIFIED item 4 and the helper's registry attempt gets a note in the post.

## 4. Create and publish the archival template

Done by the helper above (`ESC-UserArchival`, copy of `User`,
`msPKI-Private-Key-Flag` OR 0x1). Verify on DC01:

```powershell
certutil -template ESC-UserArchival | Select-String 'Private Key Flag','Template OID','msPKI-Cert-Template-OID'
certutil -config CA01\LAB-CA01-CA -catemplates | Select-String 'ESC-UserArchival'
```

Expected: flag value has bit 0x1 set, template listed as issued by the CA.
`certutil -dstemplate ESC-UserArchival` is the AD dump if the copy looks wrong.

## 5. Enroll alice with archival

On CA01, as `LAB\alice` (runas), using the same INF as section 2:

```cmd
certreq -new C:\lab\kra\alice-archival.inf C:\lab\kra\alice.req
certreq -submit -config CA01\LAB-CA01-CA C:\lab\kra\alice.req C:\lab\kra\alice.cer
certreq -accept C:\lab\kra\alice.cer
```

Record the RequestID printed by `certreq -submit` (call it `<RID>`).

Confirm the key was archived, as Administrator:

```cmd
certutil -config CA01\LAB-CA01-CA -view -restrict "RequestID=<RID>" -out "RequestID,RequesterName,CertificateTemplate,SerialNumber,KeyRecoveryAgentHashes"
certutil -config CA01\LAB-CA01-CA -cainfo kracount
```

Record the `Key Recovery Agent Hashes` value. This is the same value that event
4893 carries.

Tool check of the enumeration:

```powershell
Get-ArchivedKeyRequests -CaConfig 'CA01\LAB-CA01-CA' | Format-Table
```

Expected: one row for `<RID>`, correct Requester and Template. Record whether
the restricted view was accepted (`View` column says `restricted` or
`unrestricted`): that settles UNVERIFIED item 1 and the fallback behaviour.

## 6. Administrator retrieves the blob

```powershell
Invoke-KraRecover -RequestId <RID> -KraPfx C:\lab\kra\kra.pfx `
    -KraPfxPassword (Read-Host -AsSecureString) `
    -OutDir C:\lab\recovered -CaConfig 'CA01\LAB-CA01-CA' -PassThru
```

Expected: `Recovered = Y`, `C:\lab\recovered\<RID>.pfx`, CSV with the six
columns. Check the KRA certificate was removed from `Cert:\CurrentUser\My`
afterwards (`Get-ChildItem Cert:\CurrentUser\My` before and after).

## 7. The H12 question: ManageCA holder as officer

1. `certsrv.msc`, CA Properties, Security, add `LAB\alice` with **Manage CA**.
   Or `certipy ca -ca LAB-CA01-CA -add-officer alice -username alice@lab.local -password 'P@ssw0rd' -dc-ip 10.0.0.10`.
2. Add alice as certificate manager (Certificate Managers tab, Add), if the tab
   is shown.
3. On CA01, as alice, retry the retrieval **without** the KRA PFX import:

```powershell
Invoke-KraRecover -RequestId <RID> -KraThumbprint '' -OutDir C:\lab\alice-blob `
    -CaConfig 'CA01\LAB-CA01-CA'
```

Expected: fails with an error that names the permission, captured in the CSV.
The tool requires a KRA reference, so run `certutil -getkey` directly to record
the officer-only result:

```cmd
certutil -config CA01\LAB-CA01-CA -getkey <RID> C:\lab\alice-blob\<RID>.p7
```

Record: exit code, whether the blob was produced, and the exact text. This is
the observation that answers "can an officer run -getkey" for H12 step 5.
Also try with alice holding ManageCA but not officer, to separate the two roles.

## 8. Decrypt with the KRA key and verify the key matches

As Administrator, on CA01:

```powershell
$pw = Read-Host -AsSecureString
Invoke-KraRecover -RequestId <RID> -KraPfx C:\lab\kra\kra.pfx -KraPfxPassword $pw `
    -OutDir C:\lab\recovered -CaConfig 'CA01\LAB-CA01-CA'
```

Compare public keys (acceptance item 1):

```powershell
$rec = Get-PfxCertificate C:\lab\recovered\<RID>.pfx   # prompts for the PFX password
$issued = Get-ChildItem Cert:\CurrentUser\My | Where-Object Thumbprint -EQ $rec.Thumbprint
[Convert]::ToBase64String($rec.GetPublicKey()) -eq [Convert]::ToBase64String((Get-PfxCertificate C:\lab\kra\alice.cer).GetPublicKey())
```

Better evidence: import the recovered PFX into a throwaway profile,
`certutil -dump` both, and diff the public key modulus. Save the two dumps as
evidence files.

## 9. Capture the no-KRA recovery error (acceptance item 3)

With the archived blob already retrieved (`C:\lab\kra\<RID>.p7`, produced in
section 6 or 7 with `-KeepBlobs`), remove the KRA certificate from the store and
retry:

```powershell
Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.4.1.311.21.6' } |
    Remove-Item -Force
certutil -recoverkey C:\lab\kra\<RID>.p7 C:\lab\recovered\no-kra.pfx
```

Record the exact output. Expected class: `CRYPT_E_NOT_FOUND` /
"cannot find the certificate and private key for decryption". Keep the raw
certutil text as `evidence/E0-no-kra-error.txt`; that string is publishable.

Repeat through the tool for the CSV form:

```powershell
Invoke-KraRecover -RequestId <RID> -KraPfx C:\lab\kra\kra.pfx -KraPfxPassword $pw `
    -OutDir C:\lab\recovered-nokra -CsvPath C:\lab\kra\nokra.csv
# with the KRA cert removed from the store and the PFX deleted
```

## 10. EFS round trip (acceptance item 2)

On CA01 (or a domain client), as alice, with the issued certificate in her
profile:

```cmd
echo krarecover-efs-test > C:\lab\kra\efs.txt
cipher /e C:\lab\kra\efs.txt
cipher /c C:\lab\kra\efs.txt
```

`cipher /c` names the EFS certificate thumbprint. Confirm it is the alice
archival certificate. Then with the recovered PFX imported into a separate
profile (or after alice's profile loses the key, which is the realistic case),
decrypt:

```powershell
Import-PfxCertificate -FilePath C:\lab\recovered\<RID>.pfx -CertStoreLocation Cert:\CurrentUser\My -Password $pw
cipher /d C:\lab\kra\efs.txt
Get-Content C:\lab\kra\efs.txt
```

Record: file readable after decryption, `cipher /c` before and after, and the
readable content. If EFS refuses because of the key usage on the `User` copy,
switch the source template to one with the EFS EKU only and note it.

## 11. KRA container audit and the rogue-KRA variant

- [ ] **Re-run after the block 11 SD fix (03/12/2026).** The block 10 run
      reported `SuspiciousCount: 0` while it could not parse
      `nTSecurityDescriptor`, so the ACL was never checked. Re-run and record:
      every object `Status = Parsed`, `AuditStatus = Complete`, and
      `SuspiciousCount` matching the real ACL. `-Strict` must not throw. If it
      throws or any object is `Unreadable`/`Error`, the run proves nothing about
      the ACL: fix the read path first.

```powershell
Get-KraContainer -Baseline C:\lab\kra\kra-baseline.json -Strict | ConvertTo-Json -Depth 6
```

Expected: after section 3, one new object (or one new certificate) versus the
baseline, no suspicious write ACEs, `AuditStatus` `Complete`, `Verdict` `Clean`.
Record the per-object `Status`, `AuditStatus`, `Verdict` and `SuspiciousCount`
alongside the baseline diff for the post. A `SuspiciousCount` of 0 with
`AuditStatus: Incomplete` or `Verdict: Incomplete` is not a clean result.

Variant (H12 step 8): grant `LAB\alice` WriteProperty on `CN=KRA`, publish her
own certificate there (a plain user certificate with the KRA EKU or any
certificate the CA wraps to), then archive a new key and confirm the new blob
decrypts with the rogue private key. Record the ACE, the object, and the
successful decryption. Revert the ACE and delete the rogue object afterwards.

## 12. Rollback

```powershell
C:\lab\krarecover\Enable-KeyArchivalLab.ps1 -Rollback -Execute -RestartCa
certutil -config CA01\LAB-CA01-CA -CAInfo kracount     # expect 0
```

Then restore the CA01 snapshot if anything else changed. Keep
`C:\lab\kra\lab-state.json` and the CSV files as evidence.

## Evidence to keep

| ID | Artefact | From |
|---|---|---|
| E0 | Raw certutil no-KRA error text | section 2 and 9 |
| E1 | CA CSV with per-request Recovered/Error | section 6 |
| E2 | Recovered PFX public key dump and issued cert dump | section 8 |
| E3 | EFS before/after `cipher /c` output and plaintext | section 10 |
| E4 | KRA container baseline JSON and diff | sections 1 and 11 |
| E5 | Officer-only `certutil -getkey` result as alice | section 7 |
| E6 | Event 4893 / 4883 entries (optional correlation) | CA01 Security log |
