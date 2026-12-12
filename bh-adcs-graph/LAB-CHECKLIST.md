# LAB-CHECKLIST: bh-adcs-graph in BloodHound CE

Wave 2c, T2 acceptance. Everything here runs inside `lab.local` (VirtualBox
host-only), chengo's own lab. Nothing outside the lab is touched.

Status of the tool: rules tested against the committed escaudit fixtures. The
BloodHound ingest behaviour is from docs. This checklist is what turns it into
lab-confirmed behaviour and what to record when it does.

---

## 0. Before starting

- [ ] Snapshot `DC01` and `CA01` (`bh-adcs-graph-baseline`, 01/12/2026).
- [ ] Confirm `alice` exists and is a plain Domain User.
- [ ] Confirm `lab.local` has one Enterprise CA (`LAB-CA01-CA` on `CA01`).
- [ ] Confirm the host running BloodHound has 8 GB RAM, 4 cores and 10 GB of
      free disk. Below 8 GB the `bloodhound` container is killed with exit
      code 137 during first-start analysis.

---

## 1. Deploy BloodHound CE

BloodHound CE is a multi-tier container deployment (PostgreSQL plus the
application). The supported install is the BloodHound CLI, which is a wrapper
around Docker Compose. Source:
https://bloodhound.specterops.io/get-started/quickstart/community-edition-quickstart

**Recommended: Kali VM.** It is already in the lab network and survives
Windows reboots. Docker on WSL2 also works if Docker Desktop integration is
enabled; do not install it on `DC01` or `CA01`.

```sh
# On the Kali VM (or WSL2)
docker --version || sudo apt install -y docker.io docker-compose-v2
wget https://github.com/SpecterOps/bloodhound-cli/releases/latest/download/bloodhound-cli-linux-amd64.tar.gz
tar -xvzf bloodhound-cli-linux-amd64.tar.gz
./bloodhound-cli install
```

- [ ] Save the generated `admin` password printed at the end of the install.
- [ ] Open `http://localhost:8080/ui/login` on the VM and log in.
- [ ] Reset the password on first login.

**Reaching it from the Windows host.** The default compose file binds
`127.0.0.1`. Either:

- add a VirtualBox host-only port forward `8080 -> Kali:8080` and change the
  compose bind to `0.0.0.0:8080`, or
- run a browser inside the Kali VM.

Command used, date and BloodHound version:

```
# record here
bloodhound-cli --version:
BloodHound version shown in the UI footer:
```

**Docker-free option.** There is no supported Docker-free install: BHCE needs
PostgreSQL plus the application container, and the docs only document the
container path (`docker compose`, driven by `bloodhound-cli`). Building the
services from source with a local PostgreSQL is possible but unsupported and
not worth the lab time. If Docker is unavailable on the wave, the fallback is
offline validation:

```sh
.venv/bin/python -m bh_adcs_graph esc-audit.json --validate --json-schema
```

That proves the payload is well formed against the published schemas but not
that BloodHound ingests it. Record the gap; do not call T2 accepted on the
offline check alone.

---

## 2. Collect the baseline

- [ ] On a domain-joined Windows host in the lab, run SharpHound CE with
      certificate services collection:

```powershell
SharpHound.exe --CollectionMethods CertServices,Group,ACL,ObjectProps --ZipFilename certservices.zip
```

Check `--help` for the exact flag spelling in the installed build. The zip
must contain the `CertTemplate`, `EnterpriseCA`, `RootCA`, `NTAuthStore`,
`IssuancePolicy` and `Computer` objects; `bh-adcs-graph` reads their
`objectid`, `name`, `distinguishedname` and `Aces`.

- [ ] Upload `certservices.zip` (Administration > Data Collection > File
      Ingest) and wait for ingest to finish.
- [ ] Record the objectid of `ESC4-Template`, `LAB-CA01-CA`,
      `NTAuthCertificates` and `CA01` from the UI (they are the join keys).

---

## 3. Build the payload

```sh
cd bh-adcs-graph

# escaudit writes the collection half; --ca-host also reads the CA registry.
../escaudit/.venv/bin/escaudit --dc-ip 10.0.0.10 -u alice \
    --ca-host CA01.lab.local --json /tmp/esc-audit.json

.venv/bin/python -m bh_adcs_graph /tmp/esc-audit.json \
    --collection-zip /tmp/certservices.zip \
    -o /tmp/adcs-graph.json --validate --json-schema --stats
```

- [ ] `--validate` reports `0 error(s)`.
- [ ] `--stats` shows the expected edge kinds, and `synthetic_ids` is `0`
      (every PKI object resolved to a BloodHound objectid).
- [ ] If `synthetic_ids` is not 0, the zip did not carry the object; do not
      upload until it does, or the edges land on orphan nodes.

Upload `/tmp/adcs-graph.json` through Administration > Data Collection > File
Ingest, or the API (`POST /api/v2/file-upload/start`, upload, `finish`).

- [ ] The upload is accepted. If it is rejected for node kinds overlapping
      built-in kinds, rebuild with `--drop-declared-bh-nodes` and retry. Record
      which path BloodHound accepted: this is the main open question in the
      README.

---

## 4. Acceptance check A: ADCSIssuesCA at flags 0x80, gone at 0

Prerequisite: `alice` can enroll in `ESC4-Template`.

```powershell
# Grant Enroll and set IS_CA. Run as a tier-0 admin on DC01.
dsacls "CN=ESC4-Template,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local" /G "LAB\alice:CA;Enroll"
Set-ADObject -Identity "CN=ESC4-Template,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local" -Replace @{flags=128}
```

- [ ] Re-run escaudit, rebuild, **delete the previous `ADCSGraph` source data**
      (Administration > Database Management > source `ADCSGraph` > delete),
      then upload. OpenGraph ingest appends; without the delete a stale edge
      survives the change.
- [ ] Cypher (query `cypher/02_all_issues_ca.cypher`):

```cypher
MATCH (p)-[r:ADCSIssuesCA]->(t:CertTemplate {name: 'ESC4-TEMPLATE'})
RETURN p.name, t.name, r.flags, r.evidence
```

- [ ] Exactly one row: `ALICE@lab.local`, `ESC4-TEMPLATE`, `128`, evidence
      naming `CT_FLAG_IS_CA`.

Then set `flags = 0`:

```powershell
Set-ADObject -Identity "CN=ESC4-Template,..." -Replace @{flags=0}
```

- [ ] Re-run escaudit, delete the source data, rebuild, upload.
- [ ] The same query returns no row for alice.
- [ ] Negative control recorded: the edge existed at 0x80 and disappeared at 0.

---

## 5. Acceptance check B: ADCSESC5 for GenericAll on NTAuthCertificates

```powershell
dsacls "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local" /G "LAB\alice:GA"
```

- [ ] `dsacls` output shows `GENERIC_ALL` for `LAB\alice`.
- [ ] Rebuild, delete the source data, upload.
- [ ] Cypher (query `cypher/03_all_esc5.cypher`):

```cypher
MATCH (p)-[r:ADCSESC5]->(n:NTAuthStore)
WHERE p.name = 'ALICE@lab.local'
RETURN p.name, n.name, r.rights, r.evidence
```

- [ ] One row, `rights = ["generic_all"]`.
- [ ] The `NTAuthStore` node is the same one SharpHound created: confirm the
      node has one `objectid` and the edge did not create a duplicate node.

Negative control:

- [ ] Remove the ACE (`dsacls ... /R "LAB\alice"`), rebuild, delete the source
      data, upload, query returns no row.

---

## 6. Acceptance check C: ADCSESC17 matches Certipy

Create the template (clone `WebServer`, do not touch the default templates):

- [ ] `msPKI-Certificate-Name-Flag = 0x1` (enrollee supplies subject).
- [ ] EKU `1.3.6.1.5.5.7.3.1` (Server Authentication).
- [ ] Publish it on `LAB-CA01-CA`, grant `alice` Enroll, no manager approval.

Certipy reference output:

```sh
certipy find -u alice@lab.local -p '<password>' -dc-ip 10.0.0.10 \
    -vulnerable -enabled -stdout | tee /tmp/certipy-find.txt
certipy version
```

- [ ] Record the template names Certipy lists as ESC17. Per
      `research/esc17plus.md` the criterion is an enrollee-supplied SAN plus a
      server-auth-capable EKU (Server Authentication, Any Purpose, or no EKU).

Then the graph:

```cypher
MATCH (p)-[r:ADCSESC17]->(t:CertTemplate)
RETURN p.name, t.name, r.name_flags, r.evidence
```

- [ ] The template set from the `ADCSESC17` query equals Certipy's ESC17 set
      for the templates both tools can see. Differences must be explained in
      the log: `bh-adcs-graph` also includes no-EKU and Any Purpose templates
      by design, and it filters principals that Certipy does not filter.

---

## 7. Regression and edge-case checks

- [ ] Clean estate: run against `tests/fixtures/clean_ca.json`, upload, and
      confirm zero `ADCSIssuesCA`, `ADCSUnrevocable`, `ADCSRenewPersist`,
      `ADCSWeakCAConfig`, `ADCSESC2`, `ADCSESC5` and `ADCSESC17` edges. Nodes
      may exist; edges must not.
- [ ] H2: set `flags = 0x1000` on a clone, rebuild, confirm `ADCSUnrevocable`
      carries `flags = 4096` and mentions `CT_FLAG_DONOTPERSISTINDB`.
- [ ] H6: set `msPKI-Enrollment-Flag = 0x40 | 0x10000`, rebuild, confirm
      `ADCSRenewPersist` appears and the evidence mentions the Enroll bypass.
- [ ] H3/ESC6: `certutil -setreg policy\EditFlags +0x8000` (and separately
      `+0x40000`) on `CA01`, restart CertSvc, re-run escaudit, confirm
      `ADCSWeakCAConfig` and that `edit_flags` on the edge equals the decimal
      from the registry. Clear both afterwards.
- [ ] No duplicate edges after BloodHound's analysis pass: run the build twice,
      upload once, then

```cypher
MATCH ()-[r:ADCSESC2|ADCSESC5|ADCSESC17|ADCSIssuesCA|ADCSUnrevocable|ADCSRenewPersist|ADCSWeakCAConfig]->()
RETURN type(r), count(*)
```

  The count must equal the payload edge count. If it doubles, BloodHound
  post-processing is regenerating them; record it, it is a format finding.
- [ ] Source removal is clean: delete the `ADCSGraph` source and confirm the
      custom edges and `ADCSWeakCAConfig` nodes disappear while SharpHound
      nodes and built-in edges remain.

---

## 8. What to record

Per the testing-log and evidence-capture rules:

- [ ] `notes/testing-log.md` entry: date, BloodHound version, payload sha256,
      edge counts, each acceptance check with pass/fail.
- [ ] Screenshots: the Cypher result for checks A, B and C, and the upload
      success page (screenshot).
- [ ] The exact `certutil -getreg policy\EditFlags` decimal used for the
      `ADCSWeakCAConfig` check.
- [ ] Any upload rejection text, verbatim, if the built-in-kind question
      resolves against the current design.
- [ ] Record whether `--drop-declared-bh-nodes` was needed. If it was, that is
      a README correction and a note for the next release of the tool.

## 9. Rollback

```powershell
dsacls "CN=ESC4-Template,..." /R "LAB\alice"
dsacls "CN=NTAuthCertificates,..." /R "LAB\alice"
Set-ADObject -Identity "CN=ESC4-Template,..." -Replace @{flags=0}
certutil -setreg policy\EditFlags -0x8000
certutil -setreg policy\EditFlags -0x40000
Restart-Service CertSvc
```

- [ ] Revert the `DC01` and `CA01` snapshots if the template edits are not
      wanted in the baseline.
- [ ] Delete the `ADCSGraph` source in BloodHound, or drop the CE stack with
      `bloodhound-cli uninstall` (data loss), whichever the wave needs.
