# escaudit JSON schema, version 1.0

This is the contract between the collector, the rule engine and downstream
tooling (T2 BloodHound OpenGraph, detection packs, incident response diffs).
Published 01/12/2026 with escaudit 0.1.0.

Consumers must:

- read `schema_version` first and refuse incompatible majors;
- never assume a list exists (absent and `[]` mean the same thing);
- never treat a missing CA-side key as `false` (see "Unknown vs false").

The collector writes canonical snake_case keys. On input, rules also accept
the LDAP attribute spellings (`msPKI-Enrollment-Flag`, `pKIExtendedKeyUsage`,
`msPKI-Certificate-Policy`, ...) so a hand-written or certutil-derived
document still analyzes. Output never uses the aliases.

## 1. Top level, kind = `collection`

```json
{
  "schema_version": "1.0",
  "tool": "escaudit",
  "tool_version": "0.1.0",
  "kind": "collection",
  "collected_at": "2026-11-30T12:00:00Z",
  "domain": "lab.local",
  "forest": "lab.local",
  "configuration_nc": "CN=Configuration,DC=lab,DC=local",
  "collection": { ... },
  "low_priv_principals": [],
  "templates": [],
  "cas": [],
  "enrollment_services": [],
  "containers": [],
  "oid_objects": [],
  "kra_objects": [],
  "ntauth": [],
  "dc_config": {}
}
```

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | string | `"1.0"` |
| `kind` | string | `collection`, `analysis` or `diff` |
| `collected_at` | string | UTC, `YYYY-MM-DDTHH:MM:SSZ` |
| `domain` / `forest` | string\|null | derived from `defaultNamingContext` / `rootDomainNamingContext` |
| `configuration_nc` | string\|null | LDAP base for `CN=Public Key Services` |
| `low_priv_principals` | string[] | extra principal names to treat as low privileged |
| `dc_config` | object | optional; see 1.10 |

### 1.1 `collection`

```json
"collection": {
  "ldap": {"status": "ok", "dc": "10.0.0.10", "counts": {...}, "errors": []},
  "ca_registry": {"status": "ok", "host": "CA01.lab.local", "source": "rrp",
                  "ca_name": "LAB-CA01-CA", "errors": []},
  "certutil_dump": {"status": "ok", "source": "certutil-dump", "path": "...", "errors": []}
}
```

`status`: `ok`, `partial`, `failed`, `unreachable`, `not_requested`.
`errors` is always a string array. A `partial` CA registry block means some
values were unreadable and are absent from `cas[].config`.

### 1.2 `templates[]`

```json
{
  "name": "ESC4-Template",
  "dn": "CN=ESC4-Template,CN=Certificate Templates,...",
  "display_name": "ESC4 Template",
  "revision": 3,
  "schema_version": 4,
  "flags": 4224,
  "enrollment_flags": 0,
  "name_flags": 1,
  "private_key_flags": 0,
  "ra_signature": 0,
  "minimal_key_size": 2048,
  "eku": ["1.3.6.1.5.5.7.3.2"],
  "application_policies": ["1.3.6.1.5.5.7.3.2"],
  "ra_application_policies": [],
  "certificate_policy": [],
  "critical_extensions": ["2.5.29.15"],
  "validity_period": "0x0000000000000000",
  "published_on": ["LAB-CA01-CA"],
  "security_descriptor": "O:...G:...D:(...)",
  "aces": [ ... ]
}
```

| Field | Type | LDAP source | Notes |
|---|---|---|---|
| `name` | string | `cn` | primary key |
| `dn` | string | `distinguishedName` | |
| `display_name` | string\|null | `displayName` | |
| `revision` | int | `revision` | LDAP schema revision, unrelated to schema_version |
| `schema_version` | int | `msPKI-Template-Schema-Version` | 1..4 |
| `flags` | int | `flags` | MS-CRTD 2.4 template flags (H1/H2) |
| `enrollment_flags` | int | `msPKI-Enrollment-Flag` | MS-CRTD 2.26 |
| `name_flags` | int | `msPKI-Certificate-Name-Flag` | MS-CRTD 2.2.2 |
| `private_key_flags` | int | `msPKI-Private-Key-Flag` | MS-CRTD 2.30 |
| `ra_signature` | int | `msPKI-RA-Signature` | authorized signatures required |
| `eku` | string[] | `pKIExtendedKeyUsage` | legacy/console view |
| `application_policies` | string[] | `msPKI-Certificate-Application-Policy` | authoritative for v2+ |
| `ra_application_policies` | string[] | `msPKI-RA-Application-Policies` | ESC3 target check |
| `certificate_policy` | string[] | `msPKI-Certificate-Policy` | issuance policy OIDs (ESC13) |
| `critical_extensions` | string[] | `pKICriticalExtensions` | `2.5.29.19` = basic constraints |
| `published_on` | string[] | derived from `pKIEnrollmentService.certificateTemplates` | empty = not published |
| `security_descriptor` | string\|null | `nTSecurityDescriptor` (SD control) | SDDL |
| `aces` | object[] | decoded SD | see 1.3 |

`published_on` is explicit in the fixture and derived at load time when
absent, so a consumer can always read it from `templates[].published_on`.

### 1.3 ACE object (templates, CAs, containers, OID, KRA, NTAuth)

```json
{
  "type": "allow",
  "trustee": "Domain Users",
  "trustee_sid": "S-1-5-21-1111111111-2222222222-3333333333-513",
  "mask": 268435456,
  "object_type": null
}
```

| Field | Type | Meaning |
|---|---|---|
| `type` | `allow`\|`deny` | deny never grants a right |
| `trustee` | string\|null | resolved name; null when the SID could not be resolved |
| `trustee_sid` | string | canonical SID |
| `mask` | int | Windows access mask |
| `object_type` | string\|null | object-specific ACE GUID (Enroll, AutoEnroll, attribute GUID) |

Right names are derived, never stored, so the mapping stays in one place
(`escaudit/acl.py`): `generic_all`, `write_dac`, `write_owner`,
`write_property`, `write_property:<guid>`, `control_access`,
`control_access:<guid>`, `enroll`, `autoenroll`, `create_child`,
`delete_child`, `delete`.

CA role rights are the exception: `manage_ca` and `manage_certificates` are
emitted as `rights` entries on the ACE by the collector because they are not
AD access-mask bits. When only the raw mask is available, ESC7 falls back to
`CA_ACCESS_ADMIN` 0x1 and `CA_ACCESS_OFFICER` 0x2 (`constants.py`, marked
UNVERIFIED) and says so in the finding's `preconditions_unmet`. A rule may also read the convenience arrays
`cas[].manage_ca_principals` / `manage_certificates_principals`.

### 1.4 `cas[]`

```json
{
  "name": "LAB-CA01-CA",
  "dn": "CN=LAB-CA01-CA,CN=Enrollment Services,...",
  "dns_host_name": "CA01.lab.local",
  "certificate_templates": ["User", "WebServer"],
  "ca_certificate": {"present": true, "subject": "...", "issuer": "...",
                     "not_after": "2036-11-27T00:00:00Z",
                     "basic_constraints_ca": true, "path_length": 0,
                     "sha1": "..."},
  "security_descriptor": "O:...D:(...)",
  "aces": [ ... ],
  "manage_ca_principals": [],
  "manage_certificates_principals": [],
  "config": { ... },
  "config_source": "rrp",
  "web_enrollment": {"present": true, "epa": "off", "ntlm": true}
}
```

`config` is present only when the CA side was collected. See 1.5.

### 1.5 `cas[].config` (CA-side, optional)

```json
{
  "source": "rrp",
  "edit_flags": 294912,
  "interface_flags": 512,
  "audit_filter": 127,
  "crl_flags": 6,
  "csp": "Microsoft Software Key Storage Provider",
  "disable_extension_list_policy": ["1.3.6.1.4.1.311.25.2"],
  "disable_extension_list_module": [],
  "security": "O:...D:(...)",
  "security_raw": "0100049c..."
}
```

| Key | Type | Source | Used by |
|---|---|---|---|
| `edit_flags` | int | policy module `EditFlags` | ESC6, H3, H5, H8, H10, ESC16 |
| `interface_flags` | int | `CA\InterfaceFlags` | ESC11 |
| `audit_filter` | int | `CA\AuditFilter` | detection context |
| `crl_flags` | int | `CA\CRLFlags` | H13 context |
| `csp` / `key_provider` | string | `CA\CSP` | ESC12 |
| `disable_extension_list_policy` | string[] | `CA\DisableExtensionList` | H10, ESC16 |
| `disable_extension_list_module` | string[] | `PolicyModules\<Module>\DisableExtensionList` | H10, ESC16 |
| `security` | string | `CA\Security` decoded to SDDL | H11 |
| `accept_request_attributes_cert_path` | bool | `Config_CA_Accept_Request_Attributes_CertPath` when readable | H4 |
| `accept_request_attributes_validity_time` | bool | `Config_CA_Accept_Request_Attributes_ValidityTime` | H5 context |
| `accept_request_attributes_eku` | bool | `Config_CA_Accept_Request_Attributes_EKU` | H3 context |

### 1.6 `containers[]`

One entry per PKI container with a security descriptor. `name` is the fixed
label, not the CN, so consumers can match without parsing DNs:

`Certificate Templates`, `Certification Authorities`, `Enrollment Services`,
`NTAuthCertificates`, `KRA`, `OID`, `AIA`, `CDP`.

Fields: `name`, `dn`, `security_descriptor`, `aces`.

### 1.7 `ntauth[]`

```json
{"name": "NTAuthCertificates", "dn": "...", "certificate_count": 1, "aces": [...]}
```

### 1.8 `oid_objects[]`

```json
{"name": "1.3.6.1.4.1.311.21.8...", "oid": "1.3.6.1.4.1.311.21.8...",
 "display_name": "...", "dn": "...", "group_link": "CN=ESC13-Admins,...", "aces": [...]}
```

`group_link` is `msDS-OIDToGroupLink` (DN of the group) or null.

### 1.9 `kra_objects[]`, `enrollment_services[]`

`kra_objects[]`: `name`, `dn`, `aces`. `enrollment_services[]`: `name`,
`dns_host_name`, `certificate_templates`, `aces`.

### 1.10 Optional fact blocks

Supplied by the operator when the collector cannot reach the source. All are
optional and their absence must not be read as "false".

```json
"dc_config": {
  "dc": "DC01.lab.local",
  "strong_certificate_binding_enforcement": 2,
  "certificate_mapping_methods": 24
}
```

```json
"ca.web_enrollment": {"present": true, "epa": "required", "ntlm": true}
```

`epa`: `off` | `accept` | `required`.

```json
"alt_sec_ids": [
  {"name": "DC01$", "dn": "...", "mappings": ["X509:<SKI>..."],
   "writable_by_low_priv": true}
]
```

## 2. Top level, kind = `analysis`

```json
{
  "schema_version": "1.0",
  "tool": "escaudit",
  "tool_version": "0.1.0",
  "kind": "analysis",
  "generated_at": "2026-12-01T09:00:00Z",
  "source": {"file": "esc-audit.json", "domain": "lab.local",
             "forest": "lab.local", "collected_at": "2026-11-30T12:00:00Z"},
  "summary": {"total": 7, "by_severity": {"CRITICAL": 2, "HIGH": 5,
              "MEDIUM": 0, "LOW": 0, "INFO": 0},
              "unassessable": 4, "rules_run": 30},
  "findings": [ ... ],
  "unassessable": [{"id": "ESC8", "reason": "..."}]
}
```

### 2.1 Finding

```json
{
  "id": "H1",
  "title": "Template is marked as a CA or cross-CA certificate source",
  "severity": "CRITICAL",
  "confidence": "confirmed",
  "asset_type": "template",
  "asset": "ESC4-Template",
  "principal": "Domain Users",
  "evidence": [
    {"attribute": "flags", "value": "0x00001080 (4224)",
     "description": "CT_FLAG_IS_CA, CT_FLAG_DONOTPERSISTINDB"}
  ],
  "preconditions_unmet": ["no low-privileged write access on flags was found"],
  "recommendation": "Clear CT_FLAG_IS_CA (0x80) ...",
  "references": ["research/new-attack-surface.md H1"]
}
```

| Field | Type | Rules |
|---|---|---|
| `id` | string | one of `ESC1`..`ESC17`, `H1`..`H13` |
| `severity` | enum | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` |
| `confidence` | enum | `confirmed` (data proves it) or `latent` (precondition unobserved) |
| `asset_type` | enum | `template`, `ca`, `container`, `oid`, `principal`, `dc` |
| `asset` | string | object name (`cn` for templates/CAs/containers) |
| `principal` | string\|null | the low-privileged principal the rule is about, when one exists |
| `evidence` | object[] | at least one; `attribute` and `value` mandatory |
| `preconditions_unmet` | string[] | empty means the rule found nothing missing |
| `recommendation` | string | remediation sentence |
| `references` | string[] | research file and section |

Finding identity for diffing is `(id, asset_type, asset, principal)`. Two
findings of the same rule on the same asset with different principals are
distinct records, and a report may contain both.

### 2.2 `unassessable[]`

`{"id": "ESC8", "reason": "..."}`. This is not a finding and must never be
counted as one: it says the collected surface cannot answer the rule. A clean
`findings: []` with a non-empty `unassessable` is not a clean estate.

## 3. Top level, kind = `diff`

```json
{
  "schema_version": "1.0", "tool": "escaudit", "kind": "diff",
  "generated_at": "...",
  "baseline_source": {...}, "current_source": {...},
  "summary": {"added": 1, "removed": 0, "changed": 0,
              "baseline_total": 0, "current_total": 1},
  "added":   [{"id": "H1", "asset_type": "template", "asset": "ESC4-Template",
               "principal": "Domain Users", "severity": "CRITICAL",
               "confidence": "confirmed", "title": "..."}],
  "removed": [],
  "changed": [{"id": "H3", "from_severity": "MEDIUM", "to_severity": "HIGH",
               "from_confidence": "latent", "to_confidence": "confirmed", ...}]
}
```

`changed` only covers `severity` and `confidence` transitions. Evidence
changes on the same key are not reported: the JSON report is the record, the
diff is the triage view.

## 4. Invariants consumers may rely on

1. `schema_version` major `1` keys never change meaning or type.
2. Every integer attribute is an integer in output, never a hex string.
3. `templates[].name` and `cas[].name` are unique inside one document.
4. `published_on` is a list, possibly empty, and is authoritative for the
   publish decision.
5. ACEs are always decoded in `aces`; `security_descriptor` is a convenience
   for display and for H11's registry comparison.
6. `unassessable` never overlaps `findings`.
7. Severity ordering for display: `CRITICAL > HIGH > MEDIUM > LOW > INFO`.

## 5. Unknown vs false

A CA-side key that is absent means "not read" or "not collected", never
"disabled":

- absent `edit_flags` -> H3/H5/H8/ESC6 skip and emit `unassessable`;
- absent `disable_extension_list_*` -> no H10 and no ESC16, because the list
  may exist unread;
- absent `security` -> H11 emits `unassessable`.

The collector sets `collection.ca_registry.status` to `partial` whenever it
read some keys but not all, so a consumer can distinguish a genuinely clean CA
from an unreadable one.

## 6. Mapping for the OpenGraph tool (T2)

Node kinds: `CertificateTemplate` (`templates[].name`), `EnterpriseCA`
(`cas[].name`), `RootCA` (`ca_certificate.issuer` when self-issued),
`NTAuthStore` (`ntauth[0]`), `OID` (`oid_objects[].oid`),
`KRA` (`kra_objects[].name`), `EnrollmentService`
(`enrollment_services[].name`).

Edge inputs available today:

| Edge | Source fields |
|---|---|
| `ADCSESC2` | template `eku` empty or contains `2.5.29.37.0` + Enroll |
| `ADCSESC4` | ACEs with `generic_all`/`write_dac`/`write_owner`/`write_property` |
| `ADCSESC5` | container ACEs with `create_child`/`write_property` |
| `ADCSESC17` | `name_flags & 0x1` + server-auth EKU |
| `ADCSIssuesCA` (new) | `flags & 0x80` or `flags & 0x800` + Enroll |
| `ADCSUnrevocable` (new) | `flags & 0x1000` or `enrollment_flags & 0x4000` |
| `ADCSRenewPersist` (new) | `enrollment_flags & 0x40`/`0x10000` |
| `ADCSWeakCAConfig` (new) | `config.edit_flags` / `interface_flags` / list mismatch |

Suggested per-edge property bag, matching the T2 spec: `template`, `ca`,
`flags`, `enrollment_flags`, `name_flags`, `edit_flags`, `evidence`.
`findings[]` is keyed by `(id, asset_type, asset)` so the graph builder can
join a finding to a node without re-running the rules.
