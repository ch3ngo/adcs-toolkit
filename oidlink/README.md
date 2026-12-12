# oidlink

ESC13 amplification checker. Tool T11, hypothesis H18: a link on an issuance
policy OID is dangerous when a certificate that already carries that OID can
be obtained without the template deliberately being an "ESC13 template".
Two angles:

1. **Selection.** A template with `msPKI-Enrollment-Flag` `0x20000`
   (`CT_FLAG_ISSUANCE_POLICIES_FROM_REQUEST`) gives the requester the
   intersection of the template policy list and the policies named in the
   request. A linked OID in that list is selectable, not automatic.
2. **Emission.** An `msPKI-Enterprise-Oid` object created for an OID that is
   already emitted, by the CA certificate (its Certificate Policies) or by an
   existing template's certificate, makes the link apply to certificates the
   attacker can obtain through normal enrollment, with no template write.

The tool enumerates every template's `msPKI-Certificate-Policy` and
`msPKI-RA-Policies`, every `msPKI-Enterprise-Oid` and its
`msDS-OIDToGroupLink`, the linked group's membership and scope, the CA
certificate's Certificate Policies, and optionally the policies in issued
certificates from a `certlog` JSONL.

Status, updated 03/12/2026: analysis, DER policy parser, ACL enrollability, live
collector and CLI covered by 35 pytest tests on JSON-mocked LDAP results and
a cryptography-built CA certificate. The live ldap3 path was executed against
`lab.local` in wave 3 block 6 (03/12/2026); that first run exposed three bugs,
fixed here: ldap3's abstract Entry stores raw values under `entry_raw_attributes`,
not `raw_attributes`, so every `nTSecurityDescriptor` read came back empty and
all templates were marked "enrollability cannot be decided". `_raw_values` now
falls back to `entry_raw_attributes` (`tests/test_collect.py`). Two further
first-run fixes: the CA lookup now searches `CN=Enrollment Services` (where
`pKIEnrollmentService` lives; the old `CN=Certification Authorities` base
returned an empty `certificateTemplates` list), and an empty security
descriptor is reported as "READ_CONTROL denied, rerun as Administrator"
instead of the generic message. Run as a normal user, the DC does not return
template security descriptors at all on this build. Third fix: the live SD
parser emits ACE types such as `allow_object`; `normalize_ace` now collapses
allow* to `allow` (and deny* to `deny`), otherwise every template reported
zero enrollable principals (`tests/test_acl.py`).

## Install and run

```sh
cd oidlink
python3 -m venv --system-site-packages .venv
.venv/bin/python -m pytest -q          # 35 passed (03/12/2026)
```

Live (a normal user gets templates and OIDs but no template security
descriptors on this build, so enrollability and every ACL-based finding need
an Administrator run, see Limits):

```sh
./bin/oidlink --dc-ip 10.0.0.10 -u alice@lab.local -p 'P@ssw0rd'
```

Live, with the CA object selected explicitly and an issued-certificate log:

```sh
./bin/oidlink --dc-ip 10.0.0.10 -u alice@lab.local -p 'P@ssw0rd' \
    --ca-name LAB-CA01-CA --certlog /tmp/certlog.jsonl --json
```

Offline, from a JSON-mocked or previously collected LDAP document:

```sh
./bin/oidlink --ldap-json tests/fixtures/vulnerable.json
./bin/oidlink --ldap-json tests/fixtures/vulnerable.json --json --fail-on high
```

`--principal NAME_OR_SID` adds a principal to the low-privileged set used for
enrollability. The defaults are Everyone, Authenticated Users, Domain Users,
Domain Computers and Domain Controllers, the same set as `escaudit`.

## What is enumerated

- `CN=Certificate Templates,CN=Public Key Services,CN=Services,<Config NC>`:
  `name`, `displayName`, `msPKI-Certificate-Policy`, `msPKI-RA-Policies`,
  `msPKI-Enrollment-Flag`, `pKIExtendedKeyUsage`, `nTSecurityDescriptor`.
- `CN=OID,CN=Public Key Services,CN=Services,<Config NC>`:
  `cn`, `displayName`, `msPKI-Cert-Template-OID`, `msDS-OIDToGroupLink`.
- The `pKIEnrollmentService` object: `name`, `certificateTemplates` (published
  templates) and `cACertificate` (the CA certificate, parsed for its
  Certificate Policies extension, OID 2.5.29.32).
- Each linked group: `name`, `groupType`, `member` and its DN.
- Optional `--certlog`: one JSON object per line with a `cert.policies` list.

## Findings

| Kind | Meaning | Severity |
|---|---|---|
| `esc13_link` | A template with Enroll or AutoEnroll for a low-privileged principal lists an OID that has `msDS-OIDToGroupLink`. | HIGH when published and client-auth capable, MEDIUM otherwise |
| `link_on_emitted_oid` | A linked OID is emitted outside the template that declares it: it is in the CA certificate's Certificate Policies, or an issued certificate in `--certlog` carries it and no template lists it. | HIGH |
| `nonempty_link_group` | The linked group has members. AD is supposed to reject such a link; report the actual state. | MEDIUM |
| `template_0x20000_selectable_policy` | The template has `0x20000` and its policy list contains a linked OID, so the requester can select it. | HIGH when enrollable and client-auth capable, MEDIUM otherwise |

`esc13_link` also records `emits_by_default`: false when the template has
`0x20000`, because the policy only lands in the certificate if the request
names it. The 0x20000 finding always reports `selectable: true` and
`emits_by_default: false`.

### Why the baseline is one finding, not two

In the ESC13 baseline the linked OID is listed by the ESC13 template itself.
That is `esc13_link`. `link_on_emitted_oid` deliberately does not fire for it:
the point of that finding is a link on an OID that arrives through a source
that does not depend on the template's explicit policy list, namely the CA
certificate or an already-issued certificate. If a template lists the OID and
the CA certificate also carries it, the CA-certificate reason still fires,
because the link then applies to every certificate from that CA.

## Enrollability

`oidlink` evaluates the template DACL with the same logic as `escaudit`:

- Enroll is an extended right: `CONTROL_ACCESS` `0x100` with ObjectType
  `0e10c968-78fb-11d2-90d4-00c04f79dc55`.
- AutoEnroll is `a05b8cc2-17bc-4802-a710-e7c15ab866a2`.
- An unscoped `CONTROL_ACCESS` ACE or `GENERIC_ALL` also counts.
- Deny ACEs are never holders; group membership expansion is not attempted.

A template with no `nTSecurityDescriptor` collected is not treated as clean:
it appears under `NOT ASSESSABLE` and no `esc13_link` is claimed for it.

## certlog format

One JSON object per request:

```json
{"request_id": 41, "cert": {"policies": ["1.3.6.1.4.1.311.21.1"]}}
```

A flat `{"policies": [...]}` is accepted, as is `certificate.policies`. Each
item can be an OID string or an object with `oid` / `policy_oid`. Bad lines
are counted under `NOT ASSESSABLE`; they are not silently dropped.

## Output

The table has three sections: `FINDINGS`, `TEMPLATES` (flags, policies,
linked policies, enrollable principals, published, client auth) and
`OID OBJECTS` (OID, name, group, members, scope, emitted sources). JSON
returns the same data plus `summary`, `unassessable`, the CA certificate
policy list and the certlog policy counts.

Exit codes: `0` success, `2` input error or `--fail-on` threshold reached.
`--fail-on` accepts `info`, `low`, `medium`, `high`, `critical`.

## Limits

- Live LDAP collection was run against lab.local in wave 3 blocks 6 and 11
  (03/12/2026); see Status and "Live run" below.
- A normal domain user cannot read template `nTSecurityDescriptor` on this
  build (READ_CONTROL denied, zero values returned). The tool says so and
  marks enrollability as undecided; ACL-based findings (`esc13_link`
  enrollable-by, `template_0x20000_selectable_policy`) need an Administrator
  run.
- The lab CA certificate and every non-ESC13 template carry no Certificate
  Policies OIDs, so `link_on_emitted_oid` is only reproducible in the lab
  through the issued-certificate (`--certlog`) path.
- Group membership is whatever LDAP returns in one search. AD range retrieval
  can cap a very large group at 1500 members; for a link group that is
  supposed to be empty this does not matter, but the tool records the count it
  saw rather than claiming an exact total for huge groups.
- `published` is `unknown` when no `pKIEnrollmentService` object was
  collected. That does not suppress `esc13_link`; it only lowers severity.
- `msPKI-RA-Policies` is inventoried and shown, but it is not treated as an
  issuance policy that lands in the certificate. ESC13 findings use
  `msPKI-Certificate-Policy` only.
- Group scope is decoded from `groupType` (Global `0x2`, DomainLocal `0x4`,
  Universal `0x8`, security bit `0x80000000`). The expected ESC13 state is an
  empty universal security group; `nonempty_link_group` reports actual scope
  and membership, and `scope_ok` is a note, not a second finding.
- The tool does not perform the PKINIT step. The final proof that a TGT
  carries the linked group SID is the lab test in `LAB-CHECKLIST.md`.

## Tests

- `test_der.py`: Certificate Policies extraction from a real DER certificate
  built with `cryptography` (one policy, several, none, base64, PEM,
  malformed). `cryptography` is a test dependency only.
- `test_analyze.py`: the JSON-mocked LDAP fixture produces exactly the four
  finding kinds (3 x `esc13_link`, 1 x `link_on_emitted_oid`, 1 x
  `nonempty_link_group`, 1 x `template_0x20000_selectable_policy`); the clean
  fixture produces none; non-enrollable templates and RA policies do not
  produce ESC13; a certlog-only OID produces `link_on_emitted_oid`; extra
  principals, missing ACLs and missing groups are handled.
- `test_cli.py`: offline JSON, certlog, table, `--json-out`, `--fail-on`
  exit codes and input errors.
- `test_collect.py` and `test_acl.py`: the live-run regressions (ldap3
  `entry_raw_attributes` fallback, `allow_object` ACE normalization).

## Live run, 03/12/2026 (wave 3 block 11, H18)

The amplification case was built and confirmed on `esc-full`: an issuance
policy OID was added to the built-in `User` template (schema 1, revision 3),
bob enrolled from it **before** any OID object or link existed, then a new
`msPKI-Enterprise-Oid` for that OID was created and linked to `ESC13-Admins`.
Bob's unchanged certificate produced a TGT with `Groups : 1108,513` on the
next PKINIT, and DCSync of `krbtgt` succeeded (evidence in
`evidence/04-hypotheses/h18/` (lab notes, not published)).

Tool observations from the run:

* `schema 1` does not prevent the CA from emitting a Certificate Policies
  extension added to a stock template; the `User` certificate carried the OID.
* One HIGH `esc13_link` was reported for `User`
  (`enrollable by Domain Users; published=yes; client_auth=yes;
  emits_by_default=yes`). `link_on_emitted_oid` correctly does **not** fire
  when the same template declares the OID; the OID OBJECTS row shows
  `templates: User; issued certs: 1`, which is the amplification in one line.
* Run it with `--principal <SID>` as Administrator: a normal user cannot read
  template security descriptors on this build (unchanged from block 6).
