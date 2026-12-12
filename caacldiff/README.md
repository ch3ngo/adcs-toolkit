# caacldiff

Registry vs AD copy of the CA security descriptor. Tool T7, hypothesis H11:
the CA stores its ACL in
`HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA>\Security`
and publishes a copy to the AD object
`CN=<CA>,CN=Certification Authorities,CN=Public Key Services,CN=Services,<Configuration NC>`.
Every published CA audit reads the AD copy. If enforcement reads the registry
copy, a registry-only `ManageCA` grant is invisible to Certipy, Locksmith,
BloodHound and ESC7 checks, and it is a persistence primitive for a local
admin on the CA.

Status, 01/12/2026: parser, CA rights decoder, three-way diff, offline and
live collectors and CLI are covered by 41 pytest tests (synthetic real
self-relative descriptors built with impacket, including a wrapped registry
blob). The live RPC and LDAP paths are written against impacket rrp and
ldap3 2.9.1. They were executed against `lab.local` in wave 3 block 10
(03/12/2026, H11): four collector bugs fixed (next section), and the bob
registry-only ACE cycle was reported as exactly one REGISTRY-ONLY divergence
(`results/h11.md`, lab notes, not published). `LAB-CHECKLIST.md` is the run book.

## Live-run fixes (wave 3 block 10, 03/12/2026)

First execution against `lab.local`. Four bugs fixed in
`caacldiff/collect.py`, 41 tests still pass:

1. **Wrong AD container.** The CA-role mirror is the `pKIEnrollmentService`
   object under `CN=Enrollment Services`; the checklist's
   `CN=Certification Authorities` object is the CA certificate publication
   object with a different ACL (a bogus 20-ACE "divergence" on a clean CA).
   Default is now Enrollment Services; `CAACLDIFF_AD_CONTAINER` overrides.
2. **Missing SD flags control.** `nTSecurityDescriptor` returns no value
   without the `1.2.840.113556.1.4.801` control (value
   `30 03 02 01 07` = owner+group+DACL).
3. **ldap3 API name.** `Entry.raw_attributes` does not exist on ldap3 2.9;
   `entry_raw_attributes` is tried first.
4. **impacket return shape.** `rrp.hBaseRegQueryValue` returns a plain
   `(type, data)` tuple on current impacket; only the mocked tests return a
   dict. Both accepted now.

Operational notes: WSL cannot route to the lab segment, run it from Kali
(`CAACLDIFF_PYTHON=python3 ./bin/caacldiff ...`); the RemoteRegistry service
must be started on the CA first. The lab also disproved the checklist's
"zero diff on a clean CA" acceptance: the AD object carries class-default
and ESC5 ACEs the registry copy does not, so `state: DIVERGENCE` on a clean
CA is normal and the tool's job is the REGISTRY-ONLY section, not identity.
The H11 acceptance ("exactly one registry-only ACE, exit 2") held exactly.
See `results/h11.md` (lab notes, not published).

## What it does

1. Reads the registry `Security` value, either live over remote registry
   (`--ca-host`) or from a file (`--registry-blob`).
2. Reads the AD `pKIEnrollmentService` `nTSecurityDescriptor`, either live
   over LDAP (`--dc-ip`, `-u`, `-p`) or from a file (`--ad-sd`).
3. Decodes both into `(trustee SID, name, access mask, ACE type, object
   type)` and names the CA rights.
4. Prints the three-way diff: `BOTH`, `AD ONLY`, `REGISTRY ONLY`.
5. Exits 2 on divergence with `--fail-on-diff`.

## Install and run

The venv uses the system site packages for impacket and ldap3:

```sh
cd caacldiff
python3 -m venv --system-site-packages .venv
.venv/bin/python -m pytest -q          # 41 passed
```

Live, as an account that can read both copies (normally a CA admin):

```sh
./bin/caacldiff --ca-host 10.0.0.11 --ca-name LAB-CA01-CA \
    --dc-ip 10.0.0.10 -u Administrator@lab.local -p 'P@ssw0rd'
```

Live, AD side as a normal user and the registry side from a saved blob:

```sh
./bin/caacldiff --registry-blob /tmp/security.hex \
    --dc-ip 10.0.0.10 -u alice@lab.local -p 'P@ssw0rd'
```

Offline, both sides from files (no network, no impacket needed to parse):

```sh
./bin/caacldiff --registry-blob /tmp/security.hex --ad-sd /tmp/ad_sd.bin --json
./bin/caacldiff --registry-blob /tmp/security.hex --ad-sd /tmp/ad_sd.bin \
    --sid-map /tmp/sids.json --fail-on-diff
```

`--sid-map` is a JSON object of `SID -> name` for offline runs. Without it,
well-known SIDs and domain RIDs (512 Domain Admins, 513 Domain Users and the
rest) are still named; live runs also resolve SIDs over LDAP unless
`--no-resolve-sids` is passed.

## Input formats

`--registry-blob` accepts:

- raw bytes of the `Security` value (a file whose bytes are not printable),
- a single long hex string, with or without `0x`,
- `certutil -getreg CA\Security` output (`Security REG_BINARY = ...`),
- a `0000  01 00 04 80 ...` hex dump.

The registry value is a self-relative `SECURITY_DESCRIPTOR`. The parser does
not assume offset 0: it scans for revision 1 with `SE_SELF_RELATIVE` set, a
DACL offset inside the buffer and an ACE chain that ends exactly at
`DaclOffset + AclSize`, and reports the offset it used (for example
`offset 8, prefix 8 byte(s)`). This is deliberate: the T7 spec says the lab
copy may have a non-standard header, and the actual offset has to be
confirmed on `lab.local` rather than guessed.

`--ad-sd` accepts raw `nTSecurityDescriptor` bytes, a hex dump, or SDDL text
(`O:...D:...`, for example from `dsacls` or a PowerShell conversion).

## CA access mask

`[MS-CSRA] 3.1.1.7` (Permissions) defines the six CA role bits in the same
`ACCESS_MASK` word. The values below were re-read from the current
learn.microsoft.com page on 01/12/2026:

| Right | Bit | Meaning |
|---|---|---|
| ManageCA | `0x00000001` | CA Administrator |
| ManageCertificates | `0x00000002` | Officer |
| Auditor | `0x00000004` | Auditor |
| Operator | `0x00000008` | Operator |
| Read | `0x00000100` | Read |
| Enroll | `0x00000200` | Enroll |

MS-CSRA also states that Enroll, Officer and Administrator imply Read. The
decoder adds that implied `Read` and labels it in the output. `GenericAll`
and `GenericRead` imply the CA roles they cover. Standard security bits
(`Delete` `0x10000`, `ReadControl` `0x20000`, `WriteDac` `0x40000`,
`WriteOwner` `0x80000`) and the generic bits are named separately. Any other
bit is printed as `UNKNOWN(0x........)`; no name is invented for it.

Both copies are decoded with the CA mask, because the AD attribute stores the
CA security descriptor, not an AD object ACL. If a lab CA object turns out to
carry inherited container ACEs, run with `--exclude-inherited` and record
that in the checklist; inherited noise is not a registry/AD divergence.

## Output

The table starts with counts and `state: identical` or `state: DIVERGENCE`,
then one line per source (offset, prefix, control, owner), then the three
sections. Every ACE row shows `TYPE`, `MASK`, `RIGHTS`, `TRUSTEE SID`, `NAME`
and `OBJECT`.

`--json` prints the same data as a document:

```json
{
  "tool": "caacldiff",
  "sources": {"ad": {"kind": "binary", "path": "ad.bin", "sd_offset": 0},
               "registry": {"kind": "text", "path": "security.hex", "sd_offset": 8}},
  "ad": {"offset": 0, "control_hex": "0x8004", "owner_sid": "S-1-5-18", "aces": []},
  "registry": {"offset": 8, "prefix_bytes": 8, "aces": []},
  "diff": {"both": [], "ad_only": [], "registry_only": [],
            "has_diff": false, "summary": {"ad_total": 3, "registry_total": 3,
            "both": 3, "ad_only": 0, "registry_only": 0}},
  "has_diff": false,
  "errors": []
}
```

`--json-out PATH` writes the document while the table (or `--json`) still goes
to stdout. Exit codes: `0` success, `2` input error or divergence with
`--fail-on-diff`.

## Limits

- The SACL is not parsed; only the DACL is diffed.
- The registry value may be unreadable to a low-privileged account. That is
  reported as an input error, not as an empty side.
- A difference in ACE flags alone (inherited vs not) is not a diff. The
  identity is trustee SID, ACE type, mask and object type, per the T7 spec.
- The AD attribute can legitimately contain inherited container ACEs. Use
  `--exclude-inherited` if the clean baseline shows them, and say so in the
  notes: that is an AD-side inheritance artefact, not a registry-only grant.
- The tool does not prove which copy the CA enforces. That is H11 step 5 in
  `LAB-CHECKLIST.md` (add alice as officer and see whether the CA accepts it).

## Tests

`tests/` builds real self-relative descriptors with
`impacket.ldap.ldaptypes.SR_SECURITY_DESCRIPTOR` and parses them with
`caacldiff.sd`; the fixture is not produced by the code under test. Coverage:

- descriptor at offset 0, descriptor behind an 8-byte fake header, 64-byte
  prefix, garbage rejection, object ACE with and without a GUID;
- all six CA rights, implied Read, GenericAll, unknown bits;
- identical copies, one AD-only ACE, one registry-only ACE, mask change,
  object-type change, duplicate ACE counting, inherited filtering;
- certutil text, hex dump, binary and SDDL loaders;
- CLI JSON, table, `--sid-map`, `--json-out`, `--fail-on-diff` exit codes.
