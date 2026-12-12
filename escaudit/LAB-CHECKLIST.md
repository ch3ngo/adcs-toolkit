# escaudit live checklist, lab.local

Run book for the first live pass. Everything here is inside chengo's own lab
and needs no confirmation. Lab values:

| Item | Value |
|---|---|
| Domain | `lab.local` |
| DC | `10.0.0.10` (DC01) |
| CA host | `10.0.0.11` (CA01) |
| CA name | `LAB-CA01-CA` |
| Low-priv user | `alice` / `P@ssw0rd` |
| Admin | `Administrator` / `P@ssw0rd` |

Take a VirtualBox snapshot of DC01 and CA01 before section 4. Every step
below is reversible, but a snapshot makes the restore a one-liner and keeps
the diff clean.

## 0. Preconditions

- The lab wave has finished: domain joined, CA installed, `esc1.md` /
  `esc4.md` templates created, `alice` able to enroll in at least one
  published template.
- The tool folder is yours only; do not write into `lab/` from here.

```sh
cd escaudit
python3 -m venv --system-site-packages .venv
.venv/bin/python -m pytest -q          # 32 passed before touching the lab
```

## 1. Baseline collection

As alice (LDAP only, no `--ca-host`). This is the shape an attacker or an
unprivileged auditor gets.

```sh
./bin/escaudit collect --dc-ip 10.0.0.10 -u alice@lab.local \
    -p 'P@ssw0rd' --json /tmp/collect-alice.json
```

Expect `ldap: ok`, no `ca_registry` block. If bind fails, confirm the UPN and
that NTLM is allowed on the DC.

As Administrator with the CA half:

```sh
./bin/escaudit collect --dc-ip 10.0.0.10 -u Administrator@lab.local \
    -p 'P@ssw0rd' --ca-host 10.0.0.11 --json /tmp/collect-admin.json
```

Expect `ca_registry: ok` and `cas[0].config.edit_flags` present. If RPC is
blocked (firewall, SMB signing policy), fall back to section 1.2.

Kerberos variant, once a TGT is in the cache (`KRB5CCNAME` set):

```sh
./bin/escaudit collect --dc-ip 10.0.0.10 -u alice@lab.local -k \
    --json /tmp/collect-krb.json
```

The Kerberos path only changes the bind; the document shape must be identical
to the NTLM one apart from `collection.ldap`.

### 1.2 certutil fallback

On CA01, one dump per value, appended to one file:

```cmd
certutil -getreg policy\EditFlags > C:\lab\certutil.txt
certutil -getreg policy\DisableExtensionList >> C:\lab\certutil.txt
certutil -getreg CA\InterfaceFlags >> C:\lab\certutil.txt
certutil -getreg CA\Security >> C:\lab\certutil.txt
certutil -getreg CA\AuditFilter >> C:\lab\certutil.txt
certutil -getreg CA\CRLFlags >> C:\lab\certutil.txt
```

Copy it out, then:

```sh
./bin/escaudit collect --dc-ip 10.0.0.10 -u alice@lab.local \
    -p 'P@ssw0rd' --certutil-dump /tmp/certutil.txt \
    --json /tmp/collect-dump.json
```

Compare `cas[0].config` between `collect-admin.json` and `collect-dump.json`.
The decimal `edit_flags`, the two list arrays and `interface_flags` must be
identical. A mismatch means the parser or the key location is wrong, not the
CA.

## 2. Decoder verification (the numbers that matter)

On CA01:

```cmd
certutil -getreg policy\EditFlags
certutil -getreg CA\InterfaceFlags
certutil -getreg policy\DisableExtensionList
certutil -getreg "PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\DisableExtensionList"
```

Then on the analysis host:

```sh
jq '.cas[0].config | {edit_flags, interface_flags,
    disable_extension_list_policy, disable_extension_list_module}' \
    /tmp/collect-admin.json
```

Checks:

- `edit_flags` in JSON equals the decimal certutil prints, exactly. If
  certutil prints `40000 (262144)` for a modified CA, JSON must show
  `262144`.
- Default `interface_flags` must contain `0x200`
  (`IF_ENFORCEENCRYPTICERTREQUEST`); JSON prints the decimal.
- Both list locations are present as separate arrays. Record which one
  `certutil -getreg policy\DisableExtensionList` actually reads (the
  PolicyModules key or a literal `policy` subkey); that answers H10's
  two-location question and must be written into the H10 post.
- `flags` on a template: `jq '.templates[] | {name, flags}'` must match
  `(Get-ADObject -Filter 'objectClass -eq "pKICertificateTemplate"' -Properties flags)`.

## 3. Analyze and compare with Certipy

```sh
./bin/escaudit analyze /tmp/collect-admin.json --table
./bin/escaudit analyze /tmp/collect-admin.json --json /tmp/baseline.json
```

Expected on the pre-manipulation lab: whatever `esc1.md`/`esc4.md` left
behind, normally `ESC1` and `ESC4` on their templates, plus `ESC15` if a
schema v1 template with low-priv Enroll exists. Zero findings is only
credible if `unassessable` is short; read that list before believing it.

Certipy side:

```sh
certipy find -u alice@lab.local -p 'P@ssw0rd' -dc-ip 10.0.0.10 \
    -stdout -vulnerable
certipy find -u alice@lab.local -p 'P@ssw0rd' -dc-ip 10.0.0.10 \
    -json -output /tmp/certipy-find
```

Comparison:

| Check | Expected |
|---|---|
| ESC1 template set | identical between the two tools, for templates both can see |
| ESC4 template set and controlling principals | identical; escaudit names the principal from `aces[].trustee` |
| ESC6 | both report it once `EditFlags` has 0x40000; escaudit reports the decimal mask |
| ESC8 | Certipy reports web enrollment presence from HTTP; escaudit cannot, it prints an `unassessable` line. Record Certipy's answer by hand |
| Template `flags` | Certipy does not print it at all; escaudit does. This is the delta to show in the post |
| `EditFlags` decimal, both list locations, `InterfaceFlags`, `CA\Security` vs AD | escaudit only |
| KRA container, OID links | escaudit reports the container ACL; Certipy has no KRA/ESC5 output |

If Certipy reports a template escaudit does not, check `published_on` first:
an unpublished template is skipped by ESC1/ESC2/ESC4-confirmed on purpose.

## 4. Hypothesis checks, one manipulation at a time

After each step: recollect, analyze, diff against `/tmp/baseline.json`, then
restore. Record the diff output as evidence.

### 4.1 H1 (`flags & 0x80`) and H2 (`flags & 0x1000`)

```powershell
$cfg = (Get-ADRootDSE).configurationNamingContext
$t = [ADSI]"LDAP://CN=ESC4-Template,CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$t.psbase.InvokeSet('flags', 0x1080)
$t.SetInfo()
```

```sh
./bin/escaudit collect --dc-ip 10.0.0.10 -u Administrator@lab.local \
    -p 'P@ssw0rd' --ca-host 10.0.0.11 --json /tmp/after-h1.json
./bin/escaudit analyze /tmp/after-h1.json --json /tmp/after-h1-report.json
./bin/escaudit diff /tmp/baseline.json /tmp/after-h1-report.json --table
```

Expect `H1` CRITICAL and `H2` HIGH on `ESC4-Template`, added only, exit code
1. The H1 evidence `flags` value must render `0x00001080 (4224)` with
`CT_FLAG_IS_CA` and `CT_FLAG_DONOTPERSISTINDB`.

Restore with `InvokeSet('flags', 0)` and confirm the diff reports them
removed.

### 4.2 H3 (`EditFlags & 0x8000`)

```cmd
certutil -setreg policy\EditFlags +0x8000
net stop certsvc && net start certsvc
```

Recollect, expect `H3` and `edit_flags` increased by exactly 32768. The
evidence must name `EDITF_ATTRIBUTEEKU`.

To prove the effect end to end (H3 lab step 3), send
`CertificateUsage:1.3.6.1.5.5.7.3.2` with Certipy's `--attribute` patch and
dump the issued certificate with `certutil -dump -v`. That is out of scope for
this tool, but the finding is only credible with it.

Restore: `certutil -setreg policy\EditFlags -0x8000`, restart.

### 4.3 ESC6 (`EditFlags & 0x40000`)

```cmd
certutil -setreg policy\EditFlags +0x40000
net stop certsvc && net start certsvc
```

Expect `ESC6` on `LAB-CA01-CA`, with the enrollable authentication templates
listed in `evidence.enrollable_auth_templates`. Cross-check that Certipy also
flags ESC6 at this point.

Restore: `-0x40000`, restart.

### 4.4 H10 (list present, bit 4 clear, or locations disagree)

```cmd
reg add "HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\LAB-CA01-CA\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy" /v DisableExtensionList /t REG_MULTI_SZ /d 1.3.6.1.4.1.311.25.2 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\LAB-CA01-CA\policy" /v DisableExtensionList /t REG_MULTI_SZ /d 1.3.6.1.4.1.311.25.2 /f
certutil -setreg policy\EditFlags -4
net stop certsvc && net start certsvc
```

Expect `H10` HIGH with two `effective_state` evidence entries: bit 0x4 clear,
and (if only one location received the OID) the shadowing reason.
`ESC16` must not fire while bit 4 is clear; that is the whole point.

Then set bit 4 back and confirm the finding becomes `ESC16` (effective
suppression) instead of `H10`. That pair is the H10 post's core table.

### 4.5 ESC16 baseline check

Harden both locations and set bit 4:

```cmd
certutil -setreg policy\EditFlags +4
net stop certsvc && net start certsvc
```

Expect `ESC16` HIGH and no `H10`. Remove the OID from both lists to return to
clean.

### 4.6 ESC7 role mask confirmation

Add alice as an officer and as a CA admin on the lab CA, recollect, and check
that ESC7 appears with the raw-mask note:

```sh
certipy ca -u Administrator@lab.local -p 'P@ssw0rd' -dc-ip 10.0.0.10 \
    -ca 'LAB-CA01-CA' -add-officer alice
```

`ESC7` should be `MEDIUM` (ManageCertificates) while alice is only an officer,
and `CRITICAL` after `-add-officer` plus a CA admin grant. Because
`CA_ACCESS_ADMIN`/`CA_ACCESS_OFFICER` are marked UNVERIFIED in
`escaudit/constants.py`, this run is what promotes them: compare the reported
principal against `certutil -getreg CA\Security` decoded by hand, and if the
0x1/0x2 mapping is wrong, fix the constants and the test in
`tests/test_esc7.py` before the ESC7 post is written.

## 5. Facts to supply by hand (and why)

| Rule | Fact | Where to get it |
|---|---|---|
| ESC8 | `ca.web_enrollment` | IIS on CA01: site present, Windows auth, EPA setting |
| ESC10 | `dc_config` | each DC: `StrongCertificateBindingEnforcement`, `CertificateMappingMethods` |
| ESC12 | `ca.config.csp` | `certutil -getreg CA\CSP`, or `Get-ItemProperty` on the CertSvc key |
| ESC14 | `alt_sec_ids` | `Get-ADUser -Filter * -Properties altSecurityIdentities` plus ACLs |

Merge them into the collection JSON (keys documented in `SCHEMA.md` section
1.10) and re-analyze. Do not add a `false` you did not observe: an absent key
is "unknown" and the rule says so.

## 6. Record the run

For the post, keep:

- `/tmp/baseline.json` (analysis) and the two collection documents;
- the `diff` table for every manipulation, added and removed;
- the certutil decimal output next to `jq '.cas[0].config.edit_flags'`;
- Certipy's `-stdout -vulnerable` output for the same state;
- the one line that proves the gap: the template `flags` value present in
  escaudit and absent from Certipy's output.

Copy them next to the lab notes when the lab agent finishes writing there;
this folder owns only the tool, not the lab records.
