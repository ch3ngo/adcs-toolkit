# AD CS lab build scripts

Build and attack scripts for a three-VM Active Directory Certificate Services
lab: DC01 (domain controller), CA01 (enterprise root CA) and SRV01 (member
server), plus a Kali VM used as the attacker host. These are the working
scripts behind the lab posts at
https://chengo.dev/blog/adcs-02-building-the-lab/.

## What is here

| Path | Contents |
| --- | --- |
| `00-lab-vars.sh` | Shared variables (paths, network, domain, credentials, VM names). Sourced by the drivers. |
| `build.sh` | VBoxManage driver for block 1: host-only network, create/start/stop the VMs, guest agent waits, snapshots. |
| `ps/01` to `ps/06` | Base configuration, DC promotion, users, CA role install, CA01 and SRV01 join. |
| `ps/2A-*` | Wave 2A: certificate templates, object ACLs, LDAPS certificate, CA publish, verification. |
| `ps/2B-*` | Wave 2B: CEP/CES web enrollment, NDES, KRA and key archival, health checks. |
| `ps/2C-*` | Wave 2C: DNS fixes, pre-patch state, cumulative update install and verification. |
| `ps/W3*` | Wave 3: template fixtures, ACL edits, event capture and verification per scenario. |
| `ps/89` to `ps/98` | Repair and export helpers (secure channel, DNS, CA publish, OS/DC/CA export). |
| `ps/Export-AdcsEvents.ps1` | Event log export helper. |
| `2C-*.sh`, `cleanup2-*.sh`, `diag-*.sh` | Patch-series drivers, ACL cleanup steps and CA diagnostics. |
| `attacker-setup.sh`, `attacker-setup-kali.sh`, `windows-tools.sh` | Attacker toolchain install in WSL, on Kali and on the Windows guests. |
| `verify.sh`, `verify-inner.sh`, `switch-branch.sh`, `kali-run.sh` | Health verification, snapshot switching, remote command wrapper. |
| `pfin/`, `4bc/` | Patch-finish and 4bc matrix drivers, one script per scenario row. |
| `r2/`, `r3/`, `r3b/`, `r4h/`, `r4h3c/` | Re-test rounds: boot/teardown helpers, Linux and PowerShell probes, certificate forging helpers. |
| `w3/`, `w3b9/`, `w3b10/`, `w3b11/`, `w3b12/`, `w3e/` | Wave 3 attack transcripts and per-scenario drivers, with the matching `ps/` scripts. |
| `toggles/` | One script per CA or template setting that switches a scenario on or off. |
| `staging/` | Shared PowerShell helpers used by the audit pack scripts. |

Scripts are listed by block because later blocks patch and re-test state that
earlier blocks create. There is no single entry point for the whole series.

## Values you must adapt

All instance-specific values were replaced with placeholders:

- Network: `10.0.0.0/24`, host `10.0.0.1`, DC01 `10.0.0.10`, CA01
  `10.0.0.11`, SRV01 `10.0.0.12`, Kali `10.0.0.50`. Change the subnet and
  addresses to match your own isolated network. Kali is also reached from the
  host at 10.0.1.154 on a second network (10.0.1.0/24, management LAN), used by
  the SSH wrappers (kali@10.0.1.154).
- Domain: `lab.local` with NetBIOS name `LAB`.
- Passwords: `P@ssw0rd` for the built-in Administrator. The per-user variants
  (`P@ssw0rd-alice`, `P@ssw0rd-bob`, `P@ssw0rd-carol`, `P@ssw0rd-svc`,
  `P@ssw0rd-leaf`, `P@ssw0rd-reset`, `P@ssw0rd-user`) exist so that accounts
  keep distinct NT hashes, which several scenarios rely on. Scenario-only
  literals also appear in individual scripts: R1!OpTest2026, R1!Late2026,
  kra-recovered (KRA output PFX), FakePass123! and MachinePass123! (machine
  accounts created during Certifried/ESC tests), and kali (Kali default login).
- Paths: `C:\labdata` and `/opt/...` for the Windows VM folder, the ISO folder
  and the evidence folder. `VBoxManage` is expected on `PATH`; point `$VBM` in
  `00-lab-vars.sh` at your real binary if it is not.
- Remote host: `/home/labuser` on the Kali VM.
- Domain SID: `S-1-5-21-1111111111-2222222222-3333333333` with the original
  RIDs kept. Your own domain will have a different machine SID, so re-read any
  SID that a script compares against.

VirtualBox VM names (`ESC-DC01`, `ESC-CA01`, `ESC-SRV01`) and the CA common
name (`LAB-CA01-CA`) were left as they are. They are labels, not the domain
name, and nothing in the scripts depends on them matching `lab.local`.

## Warning

The lab is deliberately vulnerable and unpatched: weak template ACLs, SID
history disabled, NTLM relay friendly services, weak passwords, and one
domain controller left at an old build. Run these scripts only on an isolated
test network with no route to production, and never with credentials you use
elsewhere.
