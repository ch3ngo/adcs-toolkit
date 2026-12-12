# bh-adcs-graph

BloodHound OpenGraph payloads for the AD CS attack classes BloodHound does not
model: `ADCSESC2`, `ADCSESC5`, `ADCSESC17`, and four CA-side edges
(`ADCSIssuesCA`, `ADCSUnrevocable`, `ADCSRenewPersist`, `ADCSWeakCAConfig`).

Input is an `escaudit` collection document, optionally joined with a
SharpHound or BloodHound CE certservices zip so node ids reuse the objectids
BloodHound already stores. Output is one OpenGraph JSON file that can be
uploaded next to a SharpHound collection.

Status, updated 12/12/2026: the rules are tested against the committed
escaudit fixtures and a trimmed copy of the live `lab.local` collection (70
tests; 69 pass, `test_json_schema_catches_too_many_kinds` needs the optional
`jsonschema` module). Edge generation was run on live data (R3 item 17: 14
edges, 87 nodes, 0 errors), and the payload was ingested into BloodHound CE
on 12/12/2026 (block 4bd, row 61): 94 nodes, 14 edges, and a Cypher query
returns exactly the three real `ADCSESC5` edges with no noise
(`evidence/05-retests/4bd/61-bhce/`). The `--collection-zip` id-merge path is
still untested.

## Why these edges

BloodHound CE has `ADCSESC1`, `ADCSESC3`, `ADCSESC4`, `ADCSESC6a/b`,
`ADCSESC9a/b`, `ADCSESC10a/b`, `ADCSESC13` and `ADCSESC16`. It has no
`ADCSESC2`, `ADCSESC5` or `ADCSESC17`, and it models nothing on the CA side,
so a template that the CA will accept as a CA certificate source (H1), a
certificate the CA never records (H2), or an unrevocable issuance path (H13)
is invisible in the graph.

## Edge semantics

Every edge carries the T2 property bag: `template`, `ca`, `flags`,
`enrollment_flags`, `name_flags`, `edit_flags`, `evidence`. Integer fields are
always integers, `evidence` is a human-readable sentence naming the attribute
values and bits that fired.

| Edge | Start | End | Fires when |
|---|---|---|---|
| `ADCSESC2` | principal | `CertTemplate` | template is published, the principal can Enroll, and the template has Any Purpose (`2.5.29.37.0`) or no EKU. No EKU plus a critical basic constraints extension (SubCA) is labelled separately in `evidence`. |
| `ADCSESC5` | principal | `EnterpriseCA`, `NTAuthStore`, `IssuancePolicy`, `ADCSKRA`, `ADCSContainer`, `Computer` | the object's ACL grants a control right to a low-privileged principal: `generic_all`, `write_dac`, `write_owner`, `write_property`, `create_child`, `delete_child`, `delete`, or a non-enroll `control_access`. `WriteProperty` counts unscoped, or scoped to `cACertificate`/`certificateTemplates`; a scoped write to `mail` or any other attribute does not. Inherited ACEs, CREATOR OWNER/SELF and the CA's own machine account are ignored. |
| `ADCSESC17` | principal | `CertTemplate` | published, `name_flags & 0x1` (`CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`), and a server-auth-capable EKU (Server Authentication, Any Purpose, or no EKU), and the principal can Enroll. Matches Certipy's ESC17 condition. |
| `ADCSIssuesCA` | principal | `CertTemplate` | `flags & (0x80 | 0x800)` (IS_CA / IS_CROSS_CA) and the principal can Enroll. H1. |
| `ADCSUnrevocable` | principal | `CertTemplate` | `flags & 0x1000` (DONOTPERSISTINDB) or `enrollment_flags & 0x4000` (NOREVOCATIONINFOINISSUEDCERTS), and the principal can Enroll. H2/H13. |
| `ADCSRenewPersist` | principal | `CertTemplate` | `enrollment_flags & (0x40 | 0x10000)`. `0x10000` bypasses the Enroll ACE on renewal (H6), so sources are widened to every principal holding any ACE on the template. Requires a previously issued certificate, stated in `evidence`. |
| `ADCSWeakCAConfig` | `EnterpriseCA` | `ADCSWeakCAConfig` | the CA config has `edit_flags & 0x40000` (ESC6), `& 0x8000` (H3), `& 0x80000` (H8), `& 0x4` with a non-empty `DisableExtensionList` (H10), or an `accept_request_attributes_*` datum is true. `edit_flags` is echoed on the edge. |

Privileged principals (`Domain Admins`, `Enterprise Admins`, `Administrator`,
`SYSTEM`, built-in operator groups) are not sources by default. An attack path
that starts at Domain Admins is not a finding. `--include-high-priv` disables
that filter.

Absence is not false: a template with no `config` block and a CA with no
`edit_flags` produce no edge and no "clean" claim. This follows escaudit
SCHEMA.md section 5.

## Live ADCSESC5 triage, 03/12/2026

The live collection produced **52 `ADCSESC5` edges**, all noise. Triage of
every one:

| Source | Count | Why it was wrong |
|---|---|---|
| `Authenticated Users` | 37 | `DS_READ_PROPERTY` is 0x10 and `DS_WRITE_PROPERTY` is 0x20. The constant was 0x10, so the standard read mask 0x20094 decoded as `write_property` on every container, OID, KRA and the CA. |
| `Everyone` | 5 | Same read-mask decode. |
| `CA01$` (the CA machine) | 5 | The CA host's own account holds full control of its objects by default; that is the CA, not an attacker. |
| `Cert Publishers` (RID 517) | 3 | Built-in PKI publishing group; now in the privileged set. |
| `alice` / `Domain Users` on `Certificate Templates` | 2 | The container collection is a subtree search: the `ESC4-Writable` template arrived labelled as the container and its GenericAll was attributed to the container. Child DNs are now ignored. |

Result on the same stored document: **52 -> 0** ESC5 edges. The real paths
exist in the lab but never reached the document, because escaudit's old SD
parser dropped every object ACE (see the escaudit README): bob `WriteProperty`
`cACertificate` on `NTAuthCertificates`, carol `WriteProperty`
`certificateTemplates` on `LAB-CA01-CA`, carol `CreateChild`
`pKICertificateTemplate` on `Certificate Templates`, and alice `GenericAll` on
the `CA01` computer (a computer object, supplied through the BloodHound
`--collection-zip`, not by escaudit). `tests/fixtures/live_esclab.json`
restores the three object ACEs from the lab ACL dump and pins exactly those
three edges; `tests/test_live_esclab.py` also checks alice -> CA01 through an
`ObjectIndex`.

## Install

```sh
cd bh-adcs-graph
python3 -m venv .venv
.venv/bin/pip install pytest jsonschema   # tests only
```

The tool itself has no runtime dependencies. `.venv/` is gitignored.

## Usage

```sh
# Build from the dirty fixture, validate, write the payload.
.venv/bin/python -m bh_adcs_graph tests/fixtures/dirty_ca.json \
    -o out/dirty_graph.json --validate --json-schema --stats

# Join with a SharpHound/CE certservices collection so ids match.
.venv/bin/python -m bh_adcs_graph esc-audit.json \
    --collection-zip certservices.zip -o out/graph.json --validate

# Validate a payload without rebuilding it.
.venv/bin/python -m bh_adcs_graph --validate-existing out/graph.json

# With the collection available, endpoint ids are checked against it too.
.venv/bin/python -m bh_adcs_graph --validate-existing out/graph.json \
    --collection-zip certservices.zip
```

Exit codes: `0` ok, `1` bad input, `2` validation errors.

Options: `--drop-declared-bh-nodes`, `--include-high-priv`,
`--no-source-kind`, `--unrevocable-bits`, `--unrevocable-enrollment-bits`,
`--renewal-bits`, `--stats`, `--quiet`.

## Input

The required input is the escaudit document with `kind: "collection"`, the one
written by `escaudit --json`. That is the half that carries `templates[]`,
`cas[]`, `containers[]`, `ntauth[]`, `oid_objects[]`, `kra_objects[]` and
`cas[].config`. A `kind: "analysis"` document carries only findings, so the
CLI refuses it with a clear message instead of emitting an empty graph. The
fixtures used by the tests (`dirty_ca.json`, `clean_ca.json`) are collection
documents.

Field-by-field contract: [`escaudit/SCHEMA.md`](../escaudit/SCHEMA.md), sections 1.2 to 1.10.

## Output and OpenGraph format

Output is one JSON document:

```json
{
  "metadata": {"source_kind": "ADCSGraph"},
  "graph": {"nodes": [], "edges": []}
}
```

Format sources, fetched 01/12/2026:

- Payload envelope, node and edge requirements:
  https://bloodhound.specterops.io/opengraph/developer/graph-data.md
- Nodes (id rules, kinds, property rules, reserved `objectid`):
  https://bloodhound.specterops.io/opengraph/developer/nodes.md
- Edges (endpoint matching, `kind` pattern, post-processing):
  https://bloodhound.specterops.io/opengraph/developer/edges.md
- Metadata (`source_kind` only):
  https://bloodhound.specterops.io/opengraph/developer/metadata.md
- Extension definition schema (not used here, generic graph only):
  https://bloodhound.specterops.io/opengraph/developer/graph-definition.md

The published node and edge JSON schemas are vendored verbatim in `schema/` and
applied by `--json-schema`. `schema/NOTES.md` records the fetch.

Notes on the format that shaped the design:

- Node ids must not contain `:`. A GUID or SID is used as-is.
- `objectid` is reserved and must not appear in `properties`. The node `id` is
  the objectid. Edges therefore match existing BloodHound nodes by `id`.
- Property values must be primitives or homogeneous arrays of primitives. There
  are no objects and no nulls: unknown string values are `""`, not null.
- Edge kinds must match `^[A-Za-z0-9_]+$`.
- `metadata.source_kind` is appended to every node's `kinds`, which is why the
  payload stays within the three-kind limit.

## Node ids

When `--collection-zip` supplies an objectid, it is used unchanged, so the new
edges land on the existing `CertTemplate`, `EnterpriseCA`, `NTAuthStore`,
`IssuancePolicy` and `Computer` nodes. Principals are never declared: the
`start` endpoint is the trustee SID, which is already the objectid of the AD
user, group or computer.

Without a collection, every PKI object gets a deterministic synthetic id,
`adcs-<class>-<sha256[:24]>`, derived from the DN or name. It is stable across
runs, but it will not merge with a SharpHound node. The build prints a warning
in that case. Use the zip for anything that goes into BloodHound.

Node kinds reused from BloodHound: `User` (implicitly, never declared),
`Group` (implicitly), `Computer`, `CertTemplate`, `EnterpriseCA`, `RootCA`,
`NTAuthStore`, `IssuancePolicy`. Custom kinds: `ADCSKRA`,
`ADCSWeakCAConfig`, and `ADCSContainer`. `ADCSContainer` is a third custom
kind because BloodHound has no node for `CN=Certificate Templates`, the OID
container, AIA or CDP, and `ADCSESC5` needs an endpoint for control of those
containers.

## Validation

`--validate` checks, offline:

- the payload envelope (`graph.nodes`, `graph.edges`, optional `metadata`);
- node ids (non-empty, no colon, unique), kinds (1 to 3, no `tag_` prefix);
- property rules (lowercase names, primitives or homogeneous arrays, no
  reserved `objectid`, no other reserved node property);
- edge kinds (`^[A-Za-z0-9_]+$`, no unknown `ADCS*` kind);
- endpoints resolve to a declared node, a known collection object, or a SID;
- endpoint kinds against `ADCS_EDGE_ENDPOINTS` (for example `ADCSIssuesCA` must
  end at `CertTemplate`, `ADCSWeakCAConfig` must start at `EnterpriseCA`);
- every ADCS edge carries the seven required properties, with integer flag
  fields and non-empty `evidence`;
- no duplicate or self edges.

`--json-schema` adds the published node and edge schemas on top.

## Cypher

`cypher/` holds ready-to-run queries:

- `01_domain_users_to_domain_admins.cypher`: shortest path with the new edges
  plus the built-in ADCS and membership edges.
- `02_all_issues_ca.cypher`: every `ADCSIssuesCA`, graph and tabular.
- `03_all_esc5.cypher`: every `ADCSESC5`, grouped by target kind.
- `04_esc2_and_esc17.cypher`: the two template edges.
- `05_unrevocable_and_renew.cypher`: revocation evasion, unioned.
- `06_weak_ca_config.cypher`: CA-side weakness, plus the ESC6 filter.
- `07_principal_reach.cypher`: everything one SID can reach.

Group names in BloodHound are `NAME@DOMAIN`; replace `lab.local` before running
query 01. Query 07 takes an objectid, which is the SID for users, groups and
computers.

## Tests

```sh
.venv/bin/python -m pytest -q
```

Coverage: the dirty fixture produces `ADCSIssuesCA` (H1, flags 0x1080),
`ADCSUnrevocable` (H2, flags 0x1000), `ADCSESC17` (SAN plus Server
Authentication) and `ADCSWeakCAConfig` (edit_flags 0x48000, ESC6 plus H3);
the clean fixture produces zero edges and zero nodes with misleading claims;
the alice acceptance checks (edge at flags 0x80, gone at 0; `ADCSESC5` for
GenericAll on NTAuth; `ADCSESC17` matching the Certipy condition); zip id
reuse; every validator error path; the published JSON schemas; the CLI.

`tests/fixtures/live_esclab.json` is the trimmed 03/12/2026 collection and
`tests/test_live_esclab.py` pins the ESC5 triage: exactly bob -> NTAuth,
carol -> EnterpriseCA and carol -> Certificate Templates; 0x10 is not a write;
scoped writes to non-PKI attributes, inherited ACEs, CREATOR OWNER/SELF, Cert
Publishers and the CA machine account produce nothing; alice -> CA01 appears
only when the computer object comes from the `ObjectIndex`.

`test_json_schema_catches_too_many_kinds` requires the optional `jsonschema`
package and fails with `W_NO_JSONSCHEMA` when it is not installed.

## Limits and open questions

- **Declaring nodes with built-in kinds.** The nodes page says custom kinds
  must not overlap built-in kinds. This payload declares `CertTemplate`,
  `EnterpriseCA` and similar for their own objects, which is how an OpenGraph
  payload merges with existing SharpHound data on `objectid`. If a BloodHound
  release rejects the upload for that reason, rerun with
  `--drop-declared-bh-nodes`: the edges stay, the node stubs go, and the
  upload relies on the objects already existing. This is the first lab check.
- **Generic graph only.** The edge kinds are not namespaced (`ADCSIssuesCA`,
  not `ADCS_IssuesCA`) because the spec fixes those names and generic graphs
  do not require a namespace. A structured graph with an extension definition
  schema would need the namespace prefix on every node and edge kind.
- **Post-processing.** BloodHound recomputes its own ADCS edges during
  analysis. It does not know these kinds, so it should leave them alone. A
  duplicate-edge check after ingest is in the checklist.
- **`ADCSESC5` container targets.** Control of `CN=Certificate Templates`
  cannot be expressed as control of every template, because the edge would
  then duplicate `ADCSESC4` with different semantics. It targets an
  `ADCSContainer` node instead.
- **`ADCSRenewPersist` needs issuance history.** escaudit does not carry the
  CA database, so "holds a valid certificate" is a precondition stated in
  `evidence`, not a filter. This is why the edge is conservative and only
  widens when the 0x10000 bypass is set.
- **`ADCSESC2` SubCA detection** uses "no EKU plus critical basic
  constraints", per `research/esc2.md` 2.3/2.8. It does not attempt to read the
  basic constraints value, which escaudit 1.0 does not expose.
- **`RootCA` node stubs** are declared only when the collection resolves one;
  no edge in this set targets a root, so they are context, not findings.

House rules: no em dashes, dates DD/MM/YYYY, anything not lab-confirmed is
labelled "from docs".
