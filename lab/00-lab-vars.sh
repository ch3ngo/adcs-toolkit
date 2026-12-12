#!/usr/bin/env bash
# Shared variables for the lab.local AD CS lab (Block 1: base lab).
# Sourced by build.sh and every other script in this folder.
# All VirtualBox arguments are Windows paths because VBoxManage.exe runs on the Windows host.

mkdir -p /tmp/adcs-lab /tmp/adcs-lab/2ct

VBM="VBoxManage"

# Windows side paths
LAB_BASE_WIN='C:\labdata\VirtualBox VMs\adcs-lab'
ISO_DIR_WIN='C:\labdata\Downloads\adcs-lab-iso'
ISO_NAME='SERVER_EVAL_x64FRE_en-us.iso'
ISO_WIN="${ISO_DIR_WIN}\\${ISO_NAME}"
ADDITIONS_WIN='C:\Program Files\Oracle\VirtualBox\VBoxGuestAdditions.iso'

# Linux (WSL) side mirrors of the same folders
LAB_BASE='/opt/virtualbox VMs/adcs-lab'
ISO_DIR='/opt/iso'
ISO_PATH="${ISO_DIR}/${ISO_NAME}"
STAGING_LINUX="${LAB_BASE}/staging"
STAGING_WIN="${LAB_BASE_WIN}\\staging"
GUEST_SCRIPT_DIR_WIN='C:\lab'

# Network
HOSTONLY_IF='VirtualBox Host-Only Ethernet Adapter #6'
LAB_SUBNET='10.0.0.0/24'
HOST_LAB_IP='10.0.0.1'

# Domain
DOMAIN='lab.local'
NETBIOS='LAB'
DC01_IP='10.0.0.10'
CA01_IP='10.0.0.11'
SRV01_IP='10.0.0.12'
CA_COMMON_NAME='LAB-CA01-CA'

# Credentials
# Distinct per-user passwords since block 12 (item 45, 03/12/2026): the old
# shared 'P@ssw0rd-user' gave alice, bob and carol the same NT hash, which
# undermined every hash-based proof. USER_PASS stays as the alice default so
# the older alice-only drivers keep working unchanged.
ADMIN_USER='Administrator'
ADMIN_PASS='P@ssw0rd'
ALICE_PASS='P@ssw0rd-alice'
BOB_PASS='P@ssw0rd-bob'
CAROL_PASS='P@ssw0rd-carol'
USER_PASS="$ALICE_PASS"
LAB_USERS='alice bob carol'

# VM sizing (3 VMs must coexist, ~7 GB total)
DC01_NAME='ESC-DC01'
CA01_NAME='ESC-CA01'
SRV01_NAME='ESC-SRV01'
DC01_RAM=2560
CA01_RAM=2560
SRV01_RAM=2048
VM_CPUS=2
VM_DISK_MB=40960

# Windows Server 2022 Evaluation ISO install image index
# 1 = Standard Core, 2 = Standard Desktop Experience,
# 3 = Datacenter Core, 4 = Datacenter Desktop Experience
ISO_IMAGE_INDEX=2

export VBM LAB_BASE_WIN ISO_DIR_WIN ISO_WIN ADDITIONS_WIN LAB_BASE ISO_PATH
export HOSTONLY_IF DC01_IP CA01_IP SRV01_IP ADMIN_PASS USER_PASS
