# intunehunt

Intune / NDES certificate configuration audit. Tool T10 for hypothesis H16 in
`research/new-attack-surface.md` (lab notes, not published): the ESC1-over-Intune primitive is public
(Dirk-jan Mollema, `scepreq`), the estate-wide audit was missing.

The scanner answers five questions from configuration alone:

| Rule | Input | Question |
|---|---|---|
| a | Certipy JSON | Does the template the profile uses have `EnrolleeSuppliesSubject` and Client Authentication (ESC1)? |
| b | Intune export | Does the SAN format contain `{{DeviceName}}`, `{{IMEI}}`, `{{SerialNumber}}` or `{{FullyQualifiedDomainName}}`? |
| c | Intune export + `--domain` | Does the SAN template put the device in the on-prem AD DNS domain? |
| d | Certipy JSON + `--connector-account` | Does the connector/NDES account have Enroll, and is it a gMSA? |
| e | `--probe URL` | Is `mscep_admin` anonymous, and does NDES negotiate NTLM with an unauthenticated client? |

Status, 03/12/2026: 39 pytest tests; the live path has now run against the
`lab.local` NDES (wave 3 block 11) and the probe was fixed as a result: IIS sends
a bare `WWW-Authenticate: NTLM` on the first 401, so the type 2 token (the
`nb_domain`/`nb_computer`/`dns_domain` leak) only appears after a type 1. The
probe now sends an unauthenticated type 1 and decodes the challenge
(`ntlm_type1()` plus a second leg in `check()`; `tests/test_probe.py` covers
the message shape). Live result: `mscep_admin` 401 with
`Negotiate, NTLM`, decoded `LAB` / `SRV01` / `lab.local`; `GetCACaps` 200.

Practical note: the first request after an NDES app-pool start can take longer
than the 10 s default. Allow 30 s on a cold host. WSL cannot route to the
10.0.0.0/24 lab segment, so run the tool on the attacker VM or a lab
guest.

## Install and run

```sh
cd intunehunt
python3 -m pytest -q          # 39 passed (03/12/2026)

./bin/intunehunt scan \
    --certipy /tmp/certipy-find.json \
    --intune /tmp/intune-profiles.json \
    --domain lab.local \
    --connector-account 'LAB\svc-ndes$' \
    --probe http://10.0.0.12
```

Table output, from the acceptance fixture:

```
PROFILE            TEMPLATE         SPOOFABLE FIELD                                   SAN DOMAIN  DOMAIN MATCH  ESC1   ENROLL  gMSA   SEVERITY
-----------------  ---------------  ------------------------------------------------  ----------  ------------  -----  ------  -----  --------
Corp Wi-Fi (PKCS)  IntuneConnector  {{DeviceName}} (subjectAlternativeNameFormatString)  corp.local  yes           yes    yes     -      HIGH
```

`--json` emits the same information plus an `evaluations` array containing every
profile, including the ones that were not flagged and why. `--fail-on high`
exits 2 when a finding reaches that severity, for CI-style use.

`intunehunt probe <url> --json` runs only rule (e).

## Inputs

### Certipy JSON

`certipy find -json` output. The reader does not depend on one layout: it finds
the `Certificate Templates` block by key name, accepts numeric or named keys,
and collects enrollment principals from every key that mentions enrollment.
Templates are matched to profiles by `certificateTemplateName`. If the dump has
no matching template, the profile is still evaluated but marked MEDIUM with
"template missing from the dump", because the SAN half can be judged alone.

Without `--intune`, the scanner reports ESC1-capable templates whose names look
like connector/NDES templates (`intune`, `ndes`, `scep`, `connector`, `mdm`)
and that no profile references. That is the fallback audit when only AD is in
scope.

### Intune export

Both Graph shapes are accepted:

- `deviceManagement/deviceConfigurations` derived certificate profiles,
  documented as `windows10PkcsCertificateProfile`,
  `windows10SCEPCertificateProfile` and the iOS/Android equivalents. Fields
  read: `certificateTemplateName`, `certificationAuthorityName`,
  `subjectNameFormat`, `subjectNameFormatString`,
  `subjectAlternativeNameType`, `subjectAlternativeNameFormatString`,
  `customSubjectAlternativeNames`, `extendedKeyUsages`
  (`https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-windows10pkcscertificateprofile`).
- `configurationPolicies` (settings catalog). Settings are matched by
  substring on `settingDefinitionId` (`certificatetemplate`,
  `subjectalternative` + `format`, `subjectnameformat`), because Microsoft does
  not publish a stable list of those definition ids.

The SAN variable set comes from Microsoft's documented custom SAN variables.
`AAD_Device_ID` is deliberately absent: Intune chooses it, the device cannot.
`{{FullyQualifiedDomainName}}` has no fixed domain, so rule (c) cannot be
confirmed and the finding is capped at MEDIUM with a note.

## Probe

`probe` sends two unauthenticated GETs, never credentials, and does not follow
redirects:

- `/certsrv/mscep_admin/`
- `/certsrv/mscep/mscep.dll?operation=GetCACaps`

Per check it records status, `Server`, every `WWW-Authenticate` value, the auth
scheme list, a 200 byte body prefix and, when the header carries `NTLM <base64>`,
the decoded type 2 challenge: target name, flags, server challenge and AV pairs,
surfacing `NbDomainName`, `NbComputerName`, `DnsDomainName` and `DnsComputerName`.
TLS verification is off by default for lab CAs (`--verify-tls` turns it on).

## UNVERIFIED, to settle in the lab

1. **Settings catalog definition ids.** The mapping is a substring heuristic;
   confirm on a real export from an Intune trial tenant and pin the ids.
2. **gMSA detection.** Offline there is no way to tell a gMSA from a normal
   machine account: the `$` suffix only says machine account. `--connector-is-gmsa`
   exists so the operator can supply the AD answer; the live check is
   `(objectClass=msDS-GroupManagedServiceAccount)` on the connector account.
3. **Certipy JSON shape.** 4.x and 5.x differ (numeric template keys, permission
   nesting). The reader is tolerant, but only the lab dump proves it.
4. **`mscep_admin` semantics.** A 200 is not the only interesting result: IIS
   often returns 401 with NTLM, or 403, or an IP-restricted 404. The tool
   records what it sees, it does not assert what the default is.
5. **Broad-group enrollment.** If the template grants Enroll to Domain Users or
   Domain Computers, the tool treats the connector account as able to enroll and
   says so in the reasons. Confirm against the real connector account's group
   membership rather than assuming the broad grant applies.
6. **End-to-end SCEP issuance** (scepreq, strong-mapping SID SAN) is out of
   scope here; that is the H16 lab step, not the audit.

## Files

| File | Purpose |
| --- | --- |
| `intunehunt/certipy.py` | Tolerant Certipy JSON reader |
| `intunehunt/profiles.py` | Graph `deviceConfigurations` and settings catalog readers |
| `intunehunt/rules.py` | H16 rules (a) to (d), template-only fallback |
| `intunehunt/probe.py` | NDES probe and NTLM challenge decoder |
| `intunehunt/report.py` | Table and JSON output |
| `intunehunt/cli.py` | `scan` and `probe` commands |
| `tests/` | 38 pytest tests plus fixtures |
| `LAB-CHECKLIST.md` | SRV01 NDES run book |
