# intunehunt live checklist, lab.local

Run book for T10 / H16. The lab wave installs NDES on SRV01, so this checklist
covers the AD-side template, the Certipy dump and the live probe. Everything is
inside chengo's own lab. Snapshot SRV01 and CA01 before section 1.

| Item | Value |
|---|---|
| Domain | `lab.local` |
| DC | `10.0.0.10` (DC01) |
| CA host | `10.0.0.11` (CA01) |
| NDES host | `10.0.0.12` (SRV01) |
| CA name | `LAB-CA01-CA` |
| Admin | `Administrator` / `P@ssw0rd` |
| Low-priv user | `alice` / `P@ssw0rd` |
| Connector template | `ESC-NDES-Connector` (`EnrolleeSuppliesSubject` + Client Auth) |
| Connector account | `LAB\svc-ndes$` (machine account for the lab; a real tenant uses a gMSA) |

Acceptance for T10 is three observations:

1. The fixture rule set flags `{{DeviceName}}.corp.local` and not
   `AAD_Device_ID` or a cloud-domain SAN (already covered by unit tests).
2. The live probe reports the auth behaviour of `mscep_admin` on SRV01,
   including the decoded NTLM challenge when one is offered.
3. A scan of the lab Certipy dump plus a hand-written Intune-shaped profile
   references the lab template and reports the spoofable field.

## 0. Preconditions

```sh
cd intunehunt
python3 -m pytest -q          # expect the full suite to pass
```

- `certipy` is available in WSL and can reach DC01.
- `alice` can authenticate (used for `certipy find`).
- SRV01 is domain joined and a snapshot exists before the NDES role is added.

## 1. Create the connector-style template on CA01

As Administrator, `certmgr.msc` is not enough here; use the Certificate
Templates console on CA01:

1. `certtmpl.msc`, right-click `User`, Duplicate Template.
2. General: name `ESC-NDES-Connector`, validity as needed.
3. Subject Name: **Supply in the request**. This is `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`.
4. Extensions: Client Authentication EKU present, no smart card logon needed.
5. Security: Authenticated Users Read; `LAB\svc-ndes$` Read and Enroll.
   Remove Enroll from Domain Users so the template is only reachable through
   the connector account.
6. Request Handling: nothing to change for this lab.
7. Publish:

```cmd
certutil -config CA01\LAB-CA01-CA -SetCATemplates +ESC-NDES-Connector
certutil -config CA01\LAB-CA01-CA -catemplates | findstr ESC-NDES-Connector
```

Record: template published, and the ACL entry for `svc-ndes$`.

## 2. Collect the Certipy dump

From WSL:

```sh
certipy find -u alice@lab.local -p 'P@ssw0rd' -dc-ip 10.0.0.10 \
    -json -output /tmp/esc-find
ls /tmp/esc-find*.json
```

Confirm the template appears with the ESC1 markers:

```sh
python3 - <<'PY'
import json
doc = json.load(open("/tmp/esc-find.json"))
for key, tpl in doc.get("Certificate Templates", {}).items():
    if tpl.get("Template Name") == "ESC-NDES-Connector":
        print({k: tpl.get(k) for k in ("Template Name", "Enrollee Supplies Subject", "Client Authentication")})
PY
```

Expected: `Enrollee Supplies Subject: True`, `Client Authentication: True`.
Record the exact JSON keys Certipy used: this settles UNVERIFIED item 3 and the
reader's tolerance for the installed Certipy version.

## 3. Install NDES on SRV01

On SRV01, Administrator. GUI path (recommended, the cmdlet parameters vary by
version; see `Get-Help Install-AdcsNetworkDeviceEnrollmentService -Full`):

1. Server Manager, Add Roles and Features, Active Directory Certificate
   Services, **Network Device Enrollment Service**. Do not add the CA role.
2. After install, the AD CS Configuration wizard runs. Choose Network Device
   Enrollment Service, use the existing enterprise CA `CA01\LAB-CA01-CA`.
3. Service account: `LAB\svc-ndes` (a normal user for the lab; in a tenant this
   is the Intune certificate connector account, typically a gMSA).
   Password recorded in the lab notes, not in this file.
4. Key exchange certificate and RA certificate: let the wizard create them, or
   reuse existing ones. Record which.
5. IIS: confirm the `Default Web Site` has `/certsrv/mscep/` and
   `/certsrv/mscep_admin/`. Anonymous authentication on `mscep` is by design;
   `mscep_admin` is the interesting one.

Record the exact IIS authentication settings for both virtual directories
(`appcmd list config /section:system.webServer/security/authentication`), because
that is what the probe result means.

## 4. Probe the NDES endpoints

From the workstation:

```sh
cd intunehunt
./bin/intunehunt probe http://10.0.0.12 --json
```

Expected shape:

```json
{
  "target": "http://10.0.0.12",
  "checks": [
    {"name": "mscep_admin", "status": 401, "auth_schemes": ["NEGOTIATE", "NTLM"],
     "ntlm": {"domain": "LAB", "host": "SRV01", "dns_domain": "lab.local"}},
    {"name": "mscep_caps", "status": 200}
  ],
  "admin_anonymous": false,
  "ntlm_negotiated": true
}
```

Record the real values. Points to settle:

- Is `mscep_admin` 200 (anonymous challenge-password page), 401 (NTLM), 403, or
  IP-restricted? Each is a different finding.
- Does the NTLM challenge carry `NbDomainName=LAB`, `NbComputerName=SRV01`,
  `DnsDomainName=lab.local`? That decode is the information leak.
- Does `GetCACaps` answer 200 anonymously, and with which capabilities?

If SRV01 answers 401 on `mscep_admin`, keep the raw `WWW-Authenticate` header as
evidence (`curl -si http://10.0.0.12/certsrv/mscep_admin/`).

## 5. Build the Intune-shaped profile for the lab

There is no tenant in this wave, so hand-write the Graph export shape the tool
reads. Save as `C:\lab\intune-esc.json` (or `/tmp/intune-esc.json` in WSL):

```json
{
  "value": [
    {
      "@odata.type": "#microsoft.graph.windows10PkcsCertificateProfile",
      "id": "lab-connector",
      "displayName": "ESC NDES connector profile",
      "certificateTemplateName": "ESC-NDES-Connector",
      "certificationAuthority": "CA01.lab.local",
      "certificationAuthorityName": "LAB-CA01-CA",
      "subjectNameFormat": "commonName",
      "subjectNameFormatString": "CN={{DeviceName}}",
      "subjectAlternativeNameType": "domainNameService",
      "subjectAlternativeNameFormatString": "{{DeviceName}}.lab.local",
      "extendedKeyUsages": [
        { "name": "Client Authentication", "objectIdentifier": "1.3.6.1.5.5.7.3.2" }
      ]
    }
  ]
}
```

Then:

```sh
./bin/intunehunt scan --certipy /tmp/esc-find.json --intune /tmp/intune-esc.json \
    --domain lab.local --connector-account 'LAB\svc-ndes$' --probe http://10.0.0.12
```

Expected: one HIGH finding, template `ESC-NDES-Connector`, spoofable field
`{{DeviceName}} (subjectAlternativeNameFormatString)`, SAN domain `lab.local`,
domain match yes, ESC1 yes, enroll yes.

Record whether `connector_enroll` came out as a direct match or through a broad
group. If it is a direct match, the Certipy permission parsing is confirmed.

## 6. Negative controls on the live dump

Add two more profiles to the same JSON and re-run:

- SAN `AAD_Device_ID`: must not appear in the table.
- SAN `{{DeviceName}}.cloud.example`: must not appear; the JSON evaluation shows
  `domain_match: false`.

This is the same shape as the unit fixture, now with the lab's own template.

## 7. Optional: end-to-end SCEP issuance (H16 body)

Only if the NDES install is stable. This is the public primitive (Dirk-jan),
not new, but it proves the lab is a working H16 environment:

1. Get a challenge password from `mscep_admin` (anonymous or authenticated, per
   the result in section 4).
2. Run `scepreq` (`https://github.com/dirkjanm/scepreq`) with a forged SAN,
   e.g. `CN=intune-test` with SAN `intune-test.lab.local`.
3. Confirm the issued certificate carries the forged SAN.
4. Keep the certificate and the NDES log lines as evidence.

Time-box this; it is not required for T10 acceptance.

## 8. Rollback

- Remove `ESC-NDES-Connector` from the CA (`certutil -SetCATemplates -ESC-NDES-Connector`)
  and delete the template object if the snapshot is not restored.
- Uninstall the NDES role on SRV01 or restore the snapshot.
- Delete `/tmp/esc-find.json` if it contains anything sensitive (it does not,
  but keep dumps out of the repo).

## Evidence to keep

| ID | Artefact | From |
|---|---|---|
| I0 | Certipy JSON template block for `ESC-NDES-Connector` | section 2 |
| I1 | `mscep_admin` and `GetCACaps` raw responses plus probe JSON | section 4 |
| I2 | Decoded NTLM challenge (domain, host, AV pairs) | section 4 |
| I3 | Scan table and JSON with the lab profile | section 5 |
| I4 | Negative-control runs (`AAD_Device_ID`, cloud domain) | section 6 |
| I5 | Optional SCEP-issued certificate with forged SAN | section 7 |

# Live acceptance, 03/12/2026 (wave 3 block 11, H16)

| Step | Result |
|---|---|
| `intunehunt probe http://10.0.0.12` | `mscep_admin` 401, `Negotiate, NTLM`, `Microsoft-IIS/10.0`; decoded type 2 `ESC` / `SRV01` / `lab.local`; `GetCACaps` 200 (POSTPKIOperation, Renewal, SHA-512/256/1, DES3) |
| `intunehunt scan` with the lab Certipy JSON and hand-written profile | one HIGH: `NDES-Device`, `{{DeviceName}} (subjectAlternativeNameFormatString)`, `lab.local`, ESC1 yes, enroll yes |
| `mscep_admin` anonymous / Basic / `LAB\svc-ndes` NTLM | 401 / 401 / 200 + challenge |
| SCEP enrollment (`scepreq`, UPN + SID URL) | SUCCESS, `CN=intune-device`, SAN `UPN:administrator@lab.local` + SID URL `...-500` |
| `certipy auth` with the SCEP certificate | TGT for `administrator` + NT hash `76c69081...` |
| CA row | requester `LAB\svc-ndes`, template `NDES-Device`, `ccm:SRV01.lab.local` |

Tool notes: `sscep` 0.10.0 does not send a challenge password and cannot enroll
against this NDES (FAILURE / Transaction not permitted); use `scepreq`.
