# escaudit

Full-surface AD CS auditor for the series' tooling lane (T1). Reads every
AD CS object that LDAP exposes, reads the CA-side registry configuration that
LDAP cannot see, and runs one rule per ESC1-ESC17 and per hypothesis H1-H13
from `../../research/new-attack-surface.md`.

Status, updated 03/12/2026:

- Rule engine, decoders, ACL evaluation, CLI and diff: covered by the test
  suite (48 tests, synthetic fixtures, a raw-mask ESC7 case and a trimmed
  copy of the real `lab.local` collection from the H1 detection run).
- LDAP collection: executed against `lab.local` in wave 3 block 9b (H1), as
  Administrator with `--no-registry`, and again as alice with the fixed
  collector in R3 item 17 on 04/12/2026. The CA-registry (rrp) collection
  path has still not run live. See "Live run" below.
- The `certutil -getreg` fallback parser is tested against a real-shaped dump.

## Why it exists

Certipy and Locksmith read a subset: template ACLs, name flags, enrollment
flags, a few CA fields. They do not read the template `flags` attribute
(`CT_FLAG_IS_CA` 0x80, `CT_FLAG_DONOTPERSISTINDB` 0x1000), the CA
`policy\EditFlags` mask beyond a couple of bits, the two `DisableExtensionList`
locations, `InterfaceFlags`, the `Config_CA_Accept_Request_Attributes_*`
datums, the KRA container, or the registry-vs-AD CA security divergence.

escaudit reports all of it, with the attribute and value that triggered each
finding, and says which rules it could not evaluate rather than returning a
clean bill of health it cannot support.

## Install and run

The repo ships a venv with the collection dependencies visible through
`--system-site-packages`:

```sh
cd escaudit
python3 -m venv --system-site-packages .venv
./bin/escaudit --version
```

`./bin/escaudit` sets `PYTHONPATH` and runs `python -m escaudit`, so no
editable install is needed. `pip install -e .` works when a real setuptools is
available.

```sh
# collect over LDAP as a normal user (CA registry half will be partial)
./bin/escaudit collect --dc-ip 10.0.0.10 -u alice@lab.local -p 'P@ssw0rd' \
    --json /tmp/escaudit.json

# collect with the CA-side half (needs an account allowed to read the CA keys)
./bin/escaudit collect --dc-ip 10.0.0.10 -u Administrator@lab.local -p 'P@ssw0rd' \
    --ca-host 10.0.0.11 --json /tmp/escaudit.json

# analyze offline, table on stdout, JSON for tooling
./bin/escaudit analyze /tmp/escaudit.json --table
./bin/escaudit analyze /tmp/escaudit.json --json /tmp/report.json --fail-on HIGH
# old behaviour: only the document's principals + --principal, no inference
./bin/escaudit analyze /tmp/escaudit.json --no-inferred-principals --table

# what changed since the baseline (incident response, re-open checks)
./bin/escaudit diff /tmp/baseline.json /tmp/report.json --table
```

Kerberos: `-k` uses the ambient ticket cache (`KRB5CCNAME`), no password.
Certutil fallback: `--certutil-dump FILE` parses saved `certutil -getreg`
output when RPC to the CA is blocked.

## What the collector reads

LDAP (`CN=Public Key Services,CN=Services,<Configuration NC>`):

- every `pKICertificateTemplate`: all attributes via `*` (so every `msPKI-*`
  is present) plus `flags`, `revision`, `pKIExtendedKeyUsage`,
  `msPKI-Certificate-Policy`, and `nTSecurityDescriptor` requested with the
  security-descriptor control (`sdflags=0x07`);
- every `pKIEnrollmentService` and `certificationAuthority`: `cn`,
  `dNSHostName`, `certificateTemplates`, `cACertificate`, SD;
- `CN=NTAuthCertificates`, `CN=OID` (`msPKI-Enterprise-Oid`,
  `msDS-OIDToGroupLink`), `CN=KRA`, and the container SDs for Certificate
  Templates, Certification Authorities, Enrollment Services,
  NTAuthCertificates, OID, KRA, AIA, CDP;
- trustee SIDs are resolved to names, well-known SIDs and domain RIDs
  locally, the rest with one `(objectSid=...)` lookup each.

CA-side (`--ca-host`), over impacket `rrp`:

- `HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA>\`
  `EditFlags` (policy module), `InterfaceFlags`, `AuditFilter`, `CRLFlags`,
  `CSP`, `Security` (decoded to SDDL when impacket is present);
- `PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\DisableExtensionList`
  and `policy\DisableExtensionList` as separate values (H10);
- a read-only account produces `status: partial`, never a defaulted value.

## Rules

Severity is the rule's baseline. Confidence `confirmed` means the collected
data proves the configuration; `latent` means the configuration is present but
a precondition could not be observed (patch level, DC mapping, publish state).
`preconditions_unmet` always says what is missing.

| ID | Severity | Asset | Condition |
|---|---|---|---|
| ESC1 | CRITICAL | template | supplies subject (0x1) + client-auth EKU + Enroll + no approval/RA + published |
| ESC2 | HIGH | template | Any Purpose or no EKU (SubCA shape when basic constraints present) |
| ESC3 | HIGH | template | agent template (CRA EKU) + a target that accepts it and authenticates |
| ESC4 | HIGH | template | low-priv holds GenericAll/WriteDac/WriteOwner/WriteProperty/AllExtendedRights |
| ESC5 | HIGH/CRITICAL | container | low-priv write on PKI containers, NTAuth, OID, KRA, CA object (NTAuth = CRITICAL) |
| ESC6 | HIGH | CA | `EditFlags & 0x40000` |
| ESC7 | CRITICAL/MEDIUM | CA | low-priv ManageCA (CRITICAL) or ManageCertificates (MEDIUM), from named ACE rights or a raw CA access mask |
| ESC8 | HIGH | CA | web enrollment without EPA Required (needs `web_enrollment` facts) |
| ESC9 | HIGH | template | enrollment flag 0x80000 + client-auth EKU |
| ESC10 | HIGH | DC | `StrongCertificateBindingEnforcement=0` or `CertificateMappingMethods & 0x4` |
| ESC11 | HIGH | CA | `IF_ENFORCEENCRYPTICERTREQUEST` clear and ICPR not disabled |
| ESC12 | HIGH | CA | CA key on a YubiHSM-pattern KSP |
| ESC13 | HIGH | OID | group-linked policy OID emitted by an enrollable auth template |
| ESC14 | HIGH | principal | explicit mapping abuse (needs `alt_sec_ids` facts) |
| ESC15 | MEDIUM | template | schema v1 + enrollable (CVE-2024-49019, patch state unknown) |
| ESC16 | HIGH | CA | SID extension suppressed CA-wide and the on-switch is set |
| ESC17 | HIGH | template | supplies subject + server-auth EKU |
| H1 | CRITICAL/HIGH | template | `flags & 0x80` (CRITICAL) or `& 0x800` (HIGH) **and** a low-privileged principal can Enroll |
| H2 | HIGH | template | `flags & 0x1000` |
| H3 | HIGH | CA | `EditFlags & 0x8000` |
| H4 | HIGH | CA | `Config_CA_Accept_Request_Attributes_CertPath` true |
| H5 | MEDIUM | CA | `EditFlags & 0x20` |
| H6 | HIGH | template | enrollment flag 0x40 or 0x10000 |
| H7 | MEDIUM | template | name flag 0x8 |
| H8 | MEDIUM | CA | `EditFlags & 0x80000` |
| H9 | HIGH | template | enrollment flag 0x800 with `msPKI-RA-Signature = 0` |
| H10 | HIGH | CA | list present but `EditFlags & 4 == 0`, or the two list locations disagree |
| H11 | MEDIUM | CA | registry `CA\Security` differs from the AD security descriptor |
| H12 | HIGH | container | low-priv write on the KRA container |
| H13 | HIGH/MEDIUM | template | enrollment flag 0x4000 (HIGH) or 0x1000 (MEDIUM) |

Rules that need host facts the collector does not gather (IIS/EPA, DC
registry, `altSecurityIdentities`, KSP) report into `unassessable` instead of
being silently skipped.

## Decoders

`escaudit/constants.py` holds named tables for `flags`,
`msPKI-Enrollment-Flag`, `msPKI-Certificate-Name-Flag`,
`msPKI-Private-Key-Flag`, `EditFlags` and `InterfaceFlags`.
`decode_mask()` never invents a name: an unnamed bit is emitted as
`BIT_0x00000020`.

Constants marked `# UNVERIFIED` in the source (not confirmable from the
research set or the MS-CRTD/MS-WCCE text available to this block):

- enrollment flags 0x10, 0x20, 0x100, 0x200;
- name flags 0x10000, 0x01000000, 0x04000000;
- EditFlags names for 0x2, 0x8, 0x10, 0x40, 0x80, 0x100, 0x10000, 0x1000000;
- CA role masks `CA_ACCESS_ADMIN` 0x1 and `CA_ACCESS_OFFICER` 0x2 (used by ESC7
  when only a raw mask is available; the finding says so in
  `preconditions_unmet`), plus `CA_ACCESS_AUDITOR`/`OPERATOR`/`READ`;
- template `flags` bits 0x20, 0x40, 0x10000, 0x20000 are deliberately left
  unnamed (hex is printed) because their MS-CRTD 2.4 names were not
  confirmed here.

The CA's ManageCA / ManageCertificates rights are not AD access-mask bits in
any source this block could verify, so the collector emits them as named ACE
rights and the rules never guess a CA mask bit.

## Layout

```
escaudit/
  cli.py            collect / analyze / diff
  analyze.py        rule engine driver, report assembly
  model.py          document accessors and attribute aliases
  acl.py            SDDL parser, right mapping, low-priv effective rights
  constants.py      OIDs, flag tables, decoders
  rules/            one module per issue (esc1..esc17, h1..h13)
  collect/          ldap.py, registry.py, certutil.py, sd.py
tests/
  fixtures/         clean_ca.json, dirty_ca.json, live_esclab.json
  test_*.py         48 tests
SCHEMA.md           the stable JSON contract (T2 builds on it)
LAB-CHECKLIST.md    live run book against lab.local
```

## Effective rights and the default principal set

Standing default since 03/12/2026: **every ACE trustee that is a concrete
identity and not tier-0 is evaluated as low privileged**, on top of
`Everyone`, `Authenticated Users`, `Domain Users`, `Domain Computers` and
`Domain Controllers`. A specific account named in a template ACL (`alice`) is
low privileged by definition; requiring `--principal` for each one hid real
ESC1/ESC4 findings on the live collection.

- Skipped automatically: Domain Admins, Enterprise/Schema Admins, Domain
  Controllers, Enterprise Domain Controllers, Administrators and the built-in
  operator groups, `Cert Publishers` (RID 517, the CA machines' publishing
  group), SYSTEM/LOCAL SERVICE/NETWORK SERVICE, Administrator, krbtgt, Key
  Admins, and machine accounts (`NAME$`; the class is already modelled by
  `Domain Computers`).
- Skipped as non-identities: CREATOR OWNER, CREATOR GROUP, OWNER RIGHTS,
  SELF, ANONYMOUS LOGON.
- `alice@lab.local`, `LAB\alice` and `alice` are the same principal: the
  mailbox/`DOMAIN\user` address is normalised to the account name for
  matching and reporting.
- `analyze --no-inferred-principals` restores the old explicit-list behaviour.
  The same switch is available per document as `"low_priv_inferred": false`.

## Tests

```sh
.venv/bin/python -m pytest -q      # 48 passed
```

The clean fixture must produce zero findings and the dirty fixture exactly
`ESC1, ESC4, ESC6, H1, H2, H3, H10`. Any new rule that changes either fixture's
expected set has to update the fixture deliberately, not the assertion.
`tests/fixtures/live_esclab.json` is a trimmed copy of the real H1 detection
collection (03/12/2026) with the four Enroll object ACEs that the collector of
that run dropped; `tests/test_live_esclab.py` pins ESC1 on `ESC1-SAN` and
`H6-RenewalFlags`, ESC4 on `ESC4-Writable`, and no H1/ESC2 on the stock
`CA`/`SubCA`/`CrossCA` templates.

## Live run, 03/12/2026 (wave 3 block 9b, H1)

`collect --no-registry` then `analyze`, as Administrator against DC01
(`results/h1.md`, "Live tool check"). Three fixes were needed before
`collect` returned any template, all in place:

1. RootDSE fallback when ldap3 does not populate `server.info` on an NTLM
   bind.
2. A `security_descriptor_control` shape fallback for the installed ldap3.
3. `write_json` serialises `bytes` attributes (it crashed on
   `pKIExpirationPeriod`).

Result: rule H1 fired CRITICAL on `H1-Flags80`, `ESC4-Writable` and the stock
`SubCA` and `CA` templates, and HIGH on the stock `CrossCA` (0x800). The stock
three are a
false-positive class (they legitimately carry IS_CA and are not enrollable by
low-privileged users) that the rule does not filter yet.

Before: 7 findings (CRITICAL 4, HIGH 3): H1 x5, H2, H6. No ESC1 and no ESC4,
although `ESC1-SAN` has Enroll for alice and `ESC4-Writable` gives alice
GenericAll.

### Follow-up 03/12/2026: why ESC1/ESC4 stayed silent, and the fixes

Re-analysis of the same stored `escaudit-esc.json` (no re-collection) traced
three independent defects:

1. **The collector dropped every object ACE.** `binary_sd_to_aces` accepted
   ACE types 0x00/0x01 only. Enroll and AutoEnroll are extended rights carried
   by `ACCESS_ALLOWED_OBJECT_ACE` (type 0x05), so all 49 template Enroll grants
   were absent from the document. Proof in the same run:
   `evidence/03-attacks/esc1/config.txt` records
   `LAB\alice rights=0x20094` plus `LAB\alice rights=0x100 objectType=Enroll`,
   while the collection holds only the 0x20094 read ACE; the ESC4 event SDDL
   (`evidence/03-attacks/esc4/events/esc4-security.json`) has 8 allow ACEs and
   the collection has 7. Fixed in `collect/sd.py` (types 5/6, and `Flags`
   decides whether ObjectType or InheritedObjectType is meaningful).
2. **`alice@lab.local` never matched the ACE trustee `alice`.** The collection
   stores `low_priv_principals: ["alice@lab.local"]`; the matcher compared the
   full string, so alice's GenericAll on `ESC4-Writable` (0xf01ff) and her
   Enroll ACE matched nothing. Fixed in `acl.py`: UPN and `DOMAIN\user` are
   normalised to the account name (kept as an alias), and concrete non-tier-0
   trustees are evaluated by default (see "Effective rights").
3. **H1 flagged the stock templates.** `CA`, `SubCA` and `CrossCA` carry
   IS_CA/IS_CROSS_CA by design and are not enrollable by non-admins. H1 now
   requires a low-privileged Enroll on the template; the write path is ESC4's.

Also fixed while triaging: `_collect_containers` is a subtree search, so every
template arrived a second time labelled `Certificate Templates` with its own
ACL, and ESC5 attributed alice's GenericAll on `ESC4-Writable` to the
container. The collector now keeps only the container object itself, and ESC5
ignores child DNs in already-collected documents.

After, on the stored live document: **4 findings** (CRITICAL 1, HIGH 3):
`ESC4 ESC4-Writable (alice)`, `H1 ESC4-Writable (alice)`, `H2 H2-NoPersist`,
`H6 H6-RenewalFlags`; the five stock-template H1 findings and the
misattributed ESC5 are gone. ESC1 cannot fire on that file because the data it
needs was already lost by the old collector; on
`tests/fixtures/live_esclab.json` (the same collection plus the four real
Enroll ACEs) ESC1 now fires on `ESC1-SAN` and `H6-RenewalFlags`, principal
`alice`, and ESC4 fires on `ESC4-Writable`.

R3 item 17 (04/12/2026) ran the fixed auditor on a fresh LDAP collection
as alice. It reported ESC1 on `ESC1-SAN`, ESC4 on `ESC4-Writable` and H1
on `H1-Flags80`. The run did not collect CA registry or DC configuration.

## Known limits

- ESC8/ESC10/ESC12/ESC14 need facts from hosts (IIS, each DC, the CA key
  provider, per-user attributes). Supply them in the document
  (`ca.web_enrollment`, `dc_config`, `alt_sec_ids`, `ca.config.csp`) and the
  rules evaluate; otherwise they appear under `unassessable`.
- Publishing is derived from `pKIEnrollmentService.certificateTemplates`.
  A template published on a CA that was not readable is reported as latent,
  not confirmed.
- Deny ACEs are parsed but not subtracted from allows: a deny ACE never
  creates a finding, and no attempt is made to prove a deny wins the
  evaluation order. Treat a finding with a deny present as "verify by hand".
- Inherited ACEs are evaluated where they are read; the report points at the
  object that carries the ACE, which may be the parent container.
