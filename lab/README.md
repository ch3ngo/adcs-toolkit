# Build an isolated AD CS lab

This guide walks you through a manual VirtualBox build with three Windows
servers. DC01 runs Active Directory Domain Services (AD DS) and DNS. CA01
runs Active Directory Certificate Services (AD CS) as an enterprise root
certification authority. SRV01 is an ordinary domain member.

The [original lab](https://chengo.dev/blog/adcs-02-building-the-lab/) also
had a fourth VM and deliberately vulnerable configurations. This public
checkout contains sanitized scripts, not a copy of those machines. The steps
below reproduce the Windows roles on current media. **Use the VM consoles
and Windows wizards for this build.** The historical driver adds an outbound
network adapter and changes guest security settings.

## What you need

- An x64 host with hardware virtualization enabled, VirtualBox with Windows
  Server 2022 guest support, and permission to create VMs and virtual disks.
- Your own Windows Server 2022 x64 ISO. The original used Standard Evaluation
  with Desktop Experience. Check the media against the publisher's checksum
  and choose the edition by name. Image index `2` was specific to that ISO.
- Current updates on trusted offline media if the image needs them. Keep
  Windows Firewall and update services enabled.

The repository includes no Windows or Guest Additions ISO, prepared virtual
disks, VM appliances or snapshot sets. The console build needs neither WSL
nor Guest Additions.

| VirtualBox name | Windows name | Example IPv4 address | RAM | vCPUs | Disk |
| --- | --- | --- | ---: | ---: | ---: |
| `ESC-DC01` | `DC01` | `10.0.0.10` | 2560 MiB | 2 | 40 GiB |
| `ESC-CA01` | `CA01` | `10.0.0.11` | 2560 MiB | 2 | 40 GiB |
| `ESC-SRV01` | `SRV01` | `10.0.0.12` | 2048 MiB | 2 | 40 GiB |

These are the original allocations. Running all three takes 7 GiB of guest
RAM and six virtual CPUs. Leave room for the host and VirtualBox. The three
dynamic disks can grow to 120 GiB combined. Budget extra space for the ISO,
updates and snapshot changes. Increase the guest allocations if your Windows
build needs more room.

## Check isolation before first boot

1. In VirtualBox Manager, create three new 64-bit Windows Server VMs. Skip
   unattended installation and give each VM its own disk. Check that the
   names and disk locations are unused.
2. In each VM's **Settings > Network**, attach adapter 1 to **Internal
   Network**. Type the same new name, such as `adcs-private`, on all three.
   Select **Cable connected**. Disable every other adapter, including any
   default NAT adapter.
3. Check that no other VM, router or DHCP service uses that network. Keep
   shared folders, shared clipboard and drag and drop off. Use the VirtualBox
   console for access. An internal network needs no host adapter.
4. Choose a subnet that doesn't overlap your LAN, VPN or other labs. The
   table uses `10.0.0.0/24` with mask `255.255.255.0`. Leave the default
   gateway blank on all guests. Use DC01's address as the only DNS server.

Before going further, inspect each VM's network summary. All three should
show the same internal network and no NAT, bridge or host-only connection.
If you see an unexpected adapter or default route, stop and fix it first.

## Install Windows and configure the roles

### 1. Prepare all three servers

Mount the Windows ISO in each virtual optical drive, install Desktop
Experience and set unique lab-only administrator passwords. Eject the ISO
and boot from disk. Apply offline updates and finish any pending restarts.

In **Server Manager > Local Server**, set the computer names from the table
and restart. Open the Ethernet adapter's IPv4 properties and enter the
static addresses, mask and DNS settings above. Check the clocks on all
three consoles. DNS won't work until DC01 runs it.

**Ready when:** each server boots from its own disk, Local Server shows
the intended name, and the adapter details show the assigned address with
no gateway. Record the Windows edition and build for each VM.

### 2. Create the forest on DC01

In **Server Manager > Add Roles and Features**, select a role-based
installation on DC01. Add **Active Directory Domain Services** and its
management tools. From the notification flag, choose **Promote this server
to a domain controller**, then **Add a new forest**. The repository examples
use `lab.local` and NetBIOS name `LAB`. Keep DNS selected, set a separate
Directory Services Restore Mode password and store it privately. Complete
the prerequisite checks and restart after promotion.

**Ready when:** Active Directory Users and Computers shows the new domain
and DC01 under Domain Controllers. DNS Manager shows the domain's forward
lookup zone and DC01's host record with the correct address.

### 3. Join CA01 and SRV01

On each member, confirm that DNS points only to DC01. Open **System
Properties > Computer Name > Change**, select **Domain** and enter the
forest's DNS name. Use a lab account with permission to join computers.
Restart each member after Windows confirms the join.

**Ready when:** both members show the domain in Local Server after reboot
and both computer accounts appear in Active Directory on DC01. Finish any
name changes before installing the CA.

### 4. Configure the enterprise root on CA01

Sign in to CA01 with a lab account that has local administrator and forest
Enterprise Admins rights. Add **Active Directory Certificate Services** in
Server Manager. Select only **Certification Authority** and its management
tools. After installation, open **Configure Active Directory Certificate
Services** from the notification flag.

Choose **Enterprise CA**, **Root CA** and **Create a new private key**.
Review the cryptography defaults, choose a CA common name such as
`LAB-CA01-CA`, and record the validity period and database locations.
Complete the wizard. Keep the CA key and trust confined to this lab.

**Ready when:** Services shows Active Directory Certificate Services running.
In **Tools > Certification Authority**, expand the CA and open its properties.
View the CA certificate and check that the subject and issuer both match
the chosen root name and that the current date falls within its validity
period. This is the end of the base build.

## Shut down, save and restore the lab

1. Let updates and role configuration finish. Shut down Windows on SRV01,
   then CA01, then DC01. Wait for all three to show **Powered Off** in
   VirtualBox. If one hangs, check its console instead of forcing power off.
2. Before starting any VM, take a snapshot of each in VirtualBox Manager.
   Give all three the same new set label, such as `base-01`. Record the
   snapshot IDs with the addresses, domain, CA name and OS builds. Treat an
   incomplete set as unusable. Snapshots depend on the original disks.
3. To roll back, shut down the whole lab first. Restoring discards later
   changes, so save a separate complete set first if you need that state.
   Restore the matching snapshots on **all three** before booting any VM.
   Mixing dates can leave domain membership and CA records out of sync.
4. Recheck the adapters after restore. Start DC01 first and wait for AD DS
   and DNS, then start CA01 and finally SRV01. Repeat the readiness checks
   above. Use this same boot order after an ordinary shutdown.

## If something goes wrong

| Symptom | What to check |
| --- | --- |
| Windows Setup starts again | Eject the ISO and put the virtual disk first in the boot order. |
| A member can't join the domain | Compare the internal network names, cable settings, subnet masks and clocks. Check DC01's DNS zone and the member's DNS address. Public DNS can't resolve the private forest. |
| Enterprise CA is unavailable | Check that CA01 restarted after joining, that DC01 is ready and that you signed in with the required domain rights. |
| The role is installed but the CA is missing | Look for the post-install configuration task in Server Manager. Check the Application log on CA01 for Certificate Services errors. |
| A member loses domain trust after rollback | Compare all three snapshot IDs with your notes. Restore a complete matching set before changing the domain. |

## How the historical scripts differ

The [Bash driver](build.sh) used WSL on a Windows host, Windows
`VBoxManage`, and a separate Guest Additions ISO for guest control. It
automated VM creation, unattended installation, guest configuration through
[PowerShell](ps/), state exports and individual snapshots. Later experiments
depended on separate scripts and prior VM state. There is no single build
for the entire series.

- [Shared variables](00-lab-vars.sh) contain example paths and credentials.
  Windows and WSL paths must refer to the same underlying media and staging
  files. The driver also sets its own log and export paths. Never reuse
  published credentials or commit local secrets.
- The driver expects a particular host-only adapter name, sets a literal
  host address and adds NAT at creation. Its full sequence disconnects NAT
  only after configuration and export. The guest scripts also contain fixed
  addresses, domain names and CA settings. Editing the variables file alone
  won't adapt them to a new network.
- Existing VM names and local install markers can cause steps to be skipped.
  A guest agent response doesn't establish that promotion or CA setup worked.
  The snapshot routine can force a shutdown and skip an existing snapshot
  by name. Its description is fixed text, not a measurement of the guest
  build or proof that the three snapshots belong together.
