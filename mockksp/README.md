# MockKSP: ESC12 without a YubiHSM

MockKSP is a CNG Key Storage Provider (KSP) that forwards every operation to
`Microsoft Software Key Storage Provider` and does not enforce the per-key
access check. It exists so that ESC12, the "any local user can use the CA key"
case, can be demonstrated end to end in a lab with no HSM hardware.

Created 01/12/2026 for the AD CS research series (https://chengo.dev/blog/adcs-00-overview/).
Status, updated 12/12/2026: builds cleanly and was **executed on CA01** in wave
3 block 7 (`esc-full`, 20348.587), then re-run as alice on 12/12/2026 (block
4bd, row 40) with the same result: forged Administrator certificate, PKINIT
TGT and NT hash, DCSync of `krbtgt`, no CA database row and no 4886/4887. The
12/12 run found one registration defect: `Register-MockKsp.ps1` was not
writing the interface `Flags` value, so CNG returned `NTE_PROV_DLL_NOT_FOUND`
(0x8009001E) for every caller until `Flags=0x10000` was written and CA01 was
rebooted. Fixed; see "Lab findings" below.
The exact runbook is `LAB-CHECKLIST.md`.

## What this is, and what it is not

It is an emulation of the **trust failure** at the centre of ESC12: a key store
that is reachable by any local caller and performs signing, decryption and
export without asking who is calling. It is not an emulation of YubiHSM
internals, firmware, USB transport, or the `AuthKeysetPassword` registry value.
Those are device-specific details of the YubiHSM deployment; the exploitable
property is the missing caller check, and that is what MockKSP reproduces.

The mapping to the original technique:

| ESC12 (YubiHSM) | MockKSP emulation |
|---|---|
| CA key lives in an HSM reached through the YubiHSM KSP | CA key lives in the machine store of the Microsoft Software KSP, reached through MockKSP |
| KSP signs for any local user because it never checks the caller | MockKSP signs for any local user: direct open first, then the SYSTEM broker |
| Attacker needs only a local logon on the CA | Same: alice runs the demo with no admin rights |
| Forged certificate is absent from the CA database, no 4886/4887 | Same: the CA service is not involved at all |
| Key extraction from the HSM is not possible, only use | Signal: the broker never exports unless the underlying export policy allows it |

## Design

Three artefacts:

```
mockksp.dll          the KSP. Loaded by certutil.exe, powershell.exe, CertSvc.
                     Provider-level calls run in-process against MS SCP.
                     Key-level calls try the machine key directly; on failure
                     they are forwarded to the broker.
mockksp-broker.exe   a LocalSystem service with a named pipe DACL of
                     Everyone:GA. It opens the requested machine key with
                     NCRYPT_MACHINE_KEY_FLAG and executes the operation.
ksptest.exe          smoke test: loads the DLL, calls GetKeyStorageInterface,
                     checks the table, optionally signs with a named key.
```

Request flow when alice calls `NCryptSignHash` on a MockKSP key (the direct
open fails with `NTE_BAD_KEYSET`, measured on CA01: the machine key is not
visible to her, it is not an access-denied):

```
certutil.exe (alice, medium IL)
  -> ncrypt.dll
    -> mockksp.dll!SignHash
       direct NCryptOpenKey(MS SCP, machine flag)  -> NTE_BAD_KEYSET (0x80090016)
       -> \\.\pipe\mockksp-broker
          -> mockksp-broker.exe (LocalSystem)
             NCryptOpenKey(MS SCP, machine flag) -> OK
             NCryptSignHash                     -> signature
       <- signature bytes
  <- to certutil
```

When CertSvc (LocalSystem) uses MockKSP after the provider switch, the direct
open succeeds and no pipe hop happens. The public provider behaves identically
through both paths, which is what makes the proxy faithful.

### Why a broker instead of just returning a fake handle

A DLL cannot simply pretend: `certutil` will sign, and a signature has to be
produced by the real CA key. A medium-integrity process cannot open a machine
key, so the operation has to be executed by a principal that can. The broker is
that principal. Its permissive pipe is the emulated HSM channel: reachable by
anyone on the box, with no caller authorisation.

### Key storage

Keys stay where they are. MockKSP maps provider name `MockKSP` to the machine
store of `Microsoft Software Key Storage Provider` and keeps the same key name.
`Move-CaKeyToMockKsp.ps1` therefore does not copy key material; it verifies the
broker can open the CA key by name and switches `CA\CSP\Provider`. No export
happens, which is also why the emulation does not require the CA key to be
exportable.

## Build

From WSL, with mingw-w64 installed (`apt install gcc-mingw-w64-x86-64`):

```
cd mockksp
./build.sh
```

Output in `bin/`: `mockksp.dll`, `mockksp-broker.exe`, `ksptest.exe`.
The build fails if `GetKeyStorageInterface` is not in the export table.

`include/ncrypt_provider.h` carries the KSP interface declarations because
mingw-w64 does not ship `ncryptprovider.h`. The file header cites the Microsoft
documentation each declaration comes from.

## Registration

`scripts/Register-MockKsp.ps1` (elevated, CA01):

1. copies the two binaries to `C:\ProgramData\MockKSP\bin` and grants Users
   read/execute;
2. reads
   `HKLM\SYSTEM\CurrentControlSet\Control\Cryptography\Providers\Microsoft Software Key Storage Provider`
   and mirrors every value except `Image` into
   `...\Providers\MockKSP`, then sets `Image` to the DLL and writes the
   `UM\Image` + `UM\00010001` interface block (default
   `CRYPT_KEY_STORAGE_INTERFACE`, `Functions=KEY_STORAGE`);
3. stops a running broker (it locks its image), then installs and starts the
   `MockKspBroker` service;
4. checks the pipe, the registry and `certutil -csplist`. The original
   version checked `CngProvider::Providers`, which does not exist in .NET
   Framework; that check always failed and was replaced after the CA01 run.

**Reboot after the first registration.** Until the `UM\00010001` block exists
and the machine has rebooted, `NCryptOpenStorageProvider("MockKSP")` returns
`STATUS_NOT_FOUND` (0xC0000225) and `certutil -csplist` is not a reliable
check either.

`scripts/Unregister-MockKsp.ps1` reverses it and warns if a CA still points at
the provider. Its verification had the same `CngProvider::Providers` bug and
now checks the registry key.

## Using it

```
# elevated
.\Register-MockKsp.ps1
.\Move-CaKeyToMockKsp.ps1            # switch CA\CSP\Provider, restart CertSvc
.\Move-CaKeyToMockKsp.ps1 -Rollback  # back to the original provider

# as alice, no admin. -TemplateCert: a CA-issued certificate whose CDP and AIA
# are copied into the forged leaf (a leaf with no CDP fails PKINIT)
.\Invoke-Esc12Demo.ps1 -CaCert C:\lab\LAB-CA01-CA.cer -TemplateCert <issued.cer>
```

The demo does not use `certutil -csp ... -repairstore`: on Server 2022
`certutil -csp` only resolves legacy CryptoAPI CSP names (it fails with
`NTE_BAD_PROVIDER` even for `Microsoft Software Key Storage Provider`). The
bind is a `CertSetCertificateContextProperty` (`CERT_KEY_PROV_INFO`) P/Invoke,
and the forge signs through the bound certificate
(`CertificateRequest.Create`).

Behaviour worth knowing:

- `NCryptOpenKey` ignores machine versus user scope: it always targets the
  machine store. That is the missing check, stated plainly.
- Any local user can sign with any machine key while the broker runs. This is
  intentional and is the vulnerability. Do not leave it registered on a host
  that is not an isolated lab VM.
- The broker logs every request with the caller identity and status to
  `C:\ProgramData\MockKSP\broker.log`. That log is the primary evidence that a
  low-privileged account used the CA key.

## Lab findings (CA01, 03/12/2026)

- **Missing interface `Flags` value (fixed 12/12/2026).** The registration
  wrote the `UM\00010001` default value and `Functions` but not `Flags`. CNG
  then answered `NCryptOpenStorageProvider("MockKSP")` with `0x8009001E`
  (`NTE_PROV_DLL_NOT_FOUND`) for alice and Administrator, while
  `LoadLibraryW` of the same DLL succeeded. Real providers carry
  `Flags=0x10000` (MS SCP) or `0`. Writing `Flags=0x10000` and rebooting
  fixed it; the script now writes it.

- **Use-after-free in the wire builder** (fixed): `MkBuildBlob` stored a
  pointer and handlers freed the buffer before the frame was serialised, so
  every binary response (signatures, `Algorithm Group`) was garbage. It now
  copies.
- `src/mockksp.c` answers `Algorithm Group` / `Algorithm` locally as `RSA`;
  RSACng refuses to wrap a proxied key without it.
- The CA has no `CA\KeyContainer` value on this build; `Move-CaKeyToMockKsp.ps1`
  falls back to the CA common name.
- `certutil -ping` right after a CertSvc restart can throw
  `RPC_S_SERVER_UNAVAILABLE` for 10 to 25 seconds while the service already
  reports Running.
- A forged leaf with SAN UPN plus SAN DNS makes `certipy auth` ask which
  identity to use; pipe a choice in non-interactive runs.

## Limits and known risks

1. **`certutil -csp` with a KSP name: refuted on this build.** See "Using it";
   the demo binds the key through the CNG property instead.
2. **`-repairstore` key lookup.** No longer exercised (see 1). MockKSP still
   supports both lookups (OpenKey by name, EnumKeys plus ExportKey for public
   blobs).
3. **Provider surface for CertSvc.** Verified once: CertSvc signed a CRL and
   issued Request ID 30 through MockKSP. Anything not implemented returns
   `NTE_NOT_SUPPORTED`. The move script restarts the service and verifies
   `certutil -CRL`; on failure it restores the original provider
   automatically.
4. **No legacy CSP shim.** MockKSP is CNG-only. A component that insists on
   CryptoAPI (`CryptAcquireContext`) cannot use it. The CA itself uses CNG with
   MS SCP today, so this is not expected.
5. **Scope is the whole machine store.** Any local user can reach any machine
   key through the broker, not just the CA key. Acceptable on an isolated lab
   CA, not acceptable anywhere else.
6. **Padding support.** PKCS#1 v1.5, PSS and OAEP are forwarded with the hash
   algorithm and salt/label. Other padding schemes and non-RSA algorithms are
   not exercised by this wave.
7. **Table version 1.0 only.** The table declares 30 entries but announces
   version 1.0. Key attestation and claim functions return `NTE_NOT_SUPPORTED`.
8. **No key isolation between callers.** There is no per-user namespace and no
   impersonation. The broker runs everything as SYSTEM, which is the point.
9. **Detection mapping.** 5058/5061 were measured on CA01 for administrator
   key backups (`results/esc12.md`, Q26, lab notes, not published). Whether the broker's key opens and
   signatures produce 5058/5061 was not isolated in this run, so no rule is
   built on them.

## Threat model mapping, in ESC12 terms

- **Root cause reproduced:** caller-unaware key use. No ACL, no impersonation,
  no per-key policy check on open or use.
- **Precondition reproduced:** any local logon on the CA host. The demo runs as
  alice with a medium-integrity token.
- **Impact reproduced:** a certificate for an arbitrary principal, signed by
  the real CA key, with a chosen serial, absent from the CA database, with no
  4886/4887 and no exit-module mail. Measured on CA01: 0 database rows for
  serial `1122334455667788`, and the only 4886/4887 in the window were the
  legitimate issuances.
- **Not reproduced:** HSM key non-extractability as a hardware property (the
  broker inherits MS SCP's export policy), the cleartext `AuthKeysetPassword`
  registry exposure, USB or dongle-server transport, and YubiHSM firmware
  behaviour.

## Files

```
include/ncrypt_provider.h   vendored KSP interface declarations
include/mockksp_common.h    protocol, constants, shared helpers
src/mockksp.c               the KSP
src/broker.c                the SYSTEM broker service and CLI
src/wire.c                  frame encoding, pipe transport, logging
test/ksptest.c              smoke test source
test/ksptest.exe            smoke test binary (built by build.sh, not committed)
scripts/*.ps1               register, unregister, move CA key, demo
build.sh                    cross-compile and export check
bin/                        built artefacts
LAB-CHECKLIST.md            exact CA01 runbook and expected evidence
```

## Cleanup

```
.\Move-CaKeyToMockKsp.ps1 -Rollback
.\Unregister-MockKsp.ps1 -RemoveFiles
```

Then delete any forged certificates from alice's user store and the files in
`%USERPROFILE%\esc12-demo`.
