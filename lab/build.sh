#!/usr/bin/env bash
# build.sh - VBoxManage driver for the lab.local AD CS lab (Block 1: base lab).
#
# Usage:
#   ./build.sh network        create/verify the dedicated host-only lab network
#   ./build.sh create         create the three VMs (disk + NICs + DVD)
#   ./build.sh install [vm]   unattended Windows Server 2022 install (all or one)
#   ./build.sh wait [vm]      block until guestcontrol answers in the guest
#   ./build.sh config-dc01    static IP, AD DS promotion, lab users
#   ./build.sh config-ca01    static IP, domain join, Enterprise Root CA + certsrv
#   ./build.sh config-srv01   static IP, domain join, C:\tools drop folder
#   ./build.sh export         pull certutil / AD / network state into evidence/00-base
#   ./build.sh snapshot       take the base-unpatched snapshot on all three VMs
#   ./build.sh status         one-screen state of the lab
#   ./build.sh all            network -> create -> install -> config -> export -> snapshot
#
# Every step is re-runnable: existing VMs, existing network and existing AD objects
# are detected and skipped, never duplicated.
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh

LOG_DIR_WSL="/opt/adcs-lab/lab/logs"
EVID="/opt/adcs-lab/evidence/00-base"
mkdir -p "$LOG_DIR_WSL" "$EVID" "$STAGING_LINUX"

log()  { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
die()  { printf '[%s] ERROR: %s\n' "$(date +%H:%M:%S)" "$*" >&2; exit 1; }

vm_exists() { "$VBM" showvminfo "$1" >/dev/null 2>&1; }

vm_state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | sed -n 's/^VMState="\(.*\)"/\1/p'; }

# ---------------------------------------------------------------- network ---
do_network() {
    if "$VBM" list hostonlyifs | tr -d '\r' | grep -qx "Name:            ${HOSTONLY_IF}"; then
        log "host-only adapter already present: ${HOSTONLY_IF}"
    else
        log "creating host-only adapter ${HOSTONLY_IF}"
        "$VBM" hostonlyif create | tr -d '\r' | tail -2
    fi
    "$VBM" hostonlyif ipconfig "${HOSTONLY_IF}" --ip 10.0.0.1 --netmask 255.255.255.0 || die "ipconfig failed"
    "$VBM" dhcpserver modify --ifname "${HOSTONLY_IF}" --disable >/dev/null 2>&1 || true
    log "lab network: ${LAB_SUBNET}, host ${HOST_LAB_IP}, DHCP off"
    "$VBM" list hostonlyifs | tr -d '\r' | grep -A3 "Name:            ${HOSTONLY_IF}" | grep -E '^(Name|IPAddress|NetworkMask)'
    "$VBM" showvminfo "$DC01_NAME" --machinereadable 2>/dev/null | grep -q . || true
}

# ----------------------------------------------------------------- create ---
create_vm() {
    local name="$1" ram="$2"
    if vm_exists "$name"; then log "VM exists: $name"; return 0; fi
    log "creating VM $name (ram=${ram}MB cpus=${VM_CPUS} disk=${VM_DISK_MB}MB)"
    "$VBM" createvm --name "$name" --ostype Windows2022_64 --register \
        --basefolder "$LAB_BASE_WIN" >/dev/null || die "createvm $name"
    "$VBM" modifyvm "$name" \
        --memory "$ram" --cpus "$VM_CPUS" --cpu-profile host \
        --vram 32 --graphicscontroller vboxsvga --accelerate3d off \
        --audio-enabled off --usb off --usbcardreader off \
        --rtcuseutc on --ioapic on --pae off \
        --nic1 hostonly --hostonlyadapter1 "${HOSTONLY_IF}" --nictype1 82540EM \
        --nic2 nat --nictype2 82540EM --nicpromisc2 deny \
        --boot1 dvd --boot2 disk --boot3 none --boot4 none \
        --firmware bios --chipset piix3 \
        --nestedpaging on --largepages on \
        --description "lab.local AD CS lab - ${name}" >/dev/null || die "modifyvm $name"
    "$VBM" createmedium disk \
        --filename "${LAB_BASE_WIN}\\${name}\\${name}.vdi" \
        --size "$VM_DISK_MB" --format VDI --variant Standard >/dev/null || die "createmedium $name"
    "$VBM" storagectl "$name" --name SATA --add sata --controller IntelAhci --portcount 3 --bootable on >/dev/null
    "$VBM" storageattach "$name" --storagectl SATA --port 0 --device 0 --type hdd \
        --medium "${LAB_BASE_WIN}\\${name}\\${name}.vdi" >/dev/null || die "attach disk $name"
    "$VBM" storagectl "$name" --name IDE --add ide --controller PIIX4 --portcount 2 >/dev/null
    "$VBM" storageattach "$name" --storagectl IDE --port 0 --device 0 --type dvddrive \
        --medium "$ISO_WIN" >/dev/null || die "attach iso $name"
    # Second DVD drive holds the Guest Additions ISO for the whole install.
    # VBoxManage unattended install looks for the additions in the postinstall
    # script (D:/E:/F:/G:) but does not always attach the ISO itself, and with no
    # free drive it silently skips the additions, which leaves guestcontrol
    # without an agent. Attaching it up front makes the install deterministic.
    "$VBM" storageattach "$name" --storagectl IDE --port 1 --device 0 --type dvddrive \
        --medium "$ADDITIONS_WIN" >/dev/null || die "attach additions iso $name"
    log "created $name"
}

do_create() {
    [ -f "$ISO_PATH" ] || die "ISO missing: $ISO_PATH"
    mkdir -p "${LAB_BASE}/staging"
    create_vm "$DC01_NAME" "$DC01_RAM"
    create_vm "$CA01_NAME" "$CA01_RAM"
    create_vm "$SRV01_NAME" "$SRV01_RAM"
}

# ---------------------------------------------------------------- install ---
do_install_one() {
    local name="$1" hostname="$2"
    local marker="${LAB_BASE}/.installed-${name}"
    [ -f "$marker" ] && { log "$name already installed (marker present)"; return 0; }
    log "unattended install starting: $name hostname=$hostname image-index=$ISO_IMAGE_INDEX"
    local start; start=$(date +%s)
    "$VBM" unattended install "$name" \
        --iso="$ISO_WIN" \
        --user="$ADMIN_USER" --password="$ADMIN_PASS" --full-user-name="Administrator" \
        --image-index="$ISO_IMAGE_INDEX" \
        --locale=en_US --country=US --time-zone=UTC \
        --hostname="${hostname}.${DOMAIN}" \
        --install-additions --additions-iso="$ADDITIONS_WIN" \
        --start-vm=headless 2>&1 | tr -d '\r' | tail -20 || die "unattended install $name"
    log "$name install started at $(date -d @$start +%H:%M:%S), waiting for guestcontrol"
    wait_guest "$name" 3600 || die "$name never answered guestcontrol"
    log "$name install finished in $(( ($(date +%s) - start) / 60 )) min"
    "$VBM" modifyvm "$name" --boot1 disk --boot2 dvd >/dev/null
    touch "$marker"
}

do_install() {
    local target="${1:-all}"
    case "$target" in
        all)  do_install_one "$DC01_NAME" DC01; do_install_one "$CA01_NAME" CA01; do_install_one "$SRV01_NAME" SRV01 ;;
        dc01) do_install_one "$DC01_NAME" DC01 ;;
        ca01) do_install_one "$CA01_NAME" CA01 ;;
        srv01) do_install_one "$SRV01_NAME" SRV01 ;;
        *) die "unknown install target: $target" ;;
    esac
}

# ------------------------------------------------------------ guest access ---
powercycle() {
    local name="$1"
    log "$name: power cycle (guestcontrol never came up)"
    "$VBM" controlvm "$name" acpipowerbutton >/dev/null 2>&1
    local deadline=$(( $(date +%s) + 240 ))
    while [ "$(vm_state "$name")" != "poweroff" ] && [ "$(date +%s)" -lt "$deadline" ]; do sleep 5; done
    [ "$(vm_state "$name")" = "poweroff" ] || "$VBM" controlvm "$name" poweroff >/dev/null 2>&1
    sleep 5
    "$VBM" startvm "$name" --type headless >/dev/null 2>&1
    sleep 45
}

wait_guest() {
    local name="$1" timeout_s="${2:-1800}" user="${3:-$ADMIN_USER}" pass="${4:-$ADMIN_PASS}"
    local deadline=$(( $(date +%s) + timeout_s ))
    local cycles=0 start; start=$(date +%s)
    while [ "$(date +%s)" -lt "$deadline" ]; do
        if "$VBM" guestcontrol "$name" run \
              --exe 'C:\Windows\System32\cmd.exe' \
              --username "$user" --password "$pass" \
              --wait-stdout --timeout 30000 \
              -- /c echo GUEST_READY 2>/dev/null | tr -d '\r' | grep -q GUEST_READY; then
            return 0
        fi
        # One automatic power cycle if the guest never answers: the Guest Additions
        # service sometimes needs a boot after the unattended installer.
        if [ "$cycles" -eq 0 ] && [ $(( $(date +%s) - start )) -gt 900 ]; then
            cycles=1
            powercycle "$name"
            start=$(date +%s)
            deadline=$(( $(date +%s) + 900 ))
        fi
        sleep 20
    done
    return 1
}

guest_mkdirs() {
    local name="$1" user="${2:-$ADMIN_USER}" pass="${3:-$ADMIN_PASS}"
    # PowerShell rather than cmd: VBoxManage re-joins argv and cmd "&" chains
    # do not survive reliably, while -Command output is captured consistently.
    "$VBM" guestcontrol "$name" run \
        --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
        --username "$user" --password "$pass" --wait-stdout --wait-stderr --timeout 120000 \
        -- -NoProfile -Command "New-Item -ItemType Directory -Force -Path 'C:\lab','C:\lab\logs','C:\lab\export' | Out-Null; 'MKDIR_OK'" \
        2>&1 | tr -d '\r' | grep -q MKDIR_OK
}

# push_ps <vm> <ps-file> [user] [pass] : copy the script to C:\lab and run it
ps_mac() {
    "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^macaddress1="\(.*\)"/\1/p'
}

push_ps() {
    local name="$1" psfile="$2" user="${3:-$ADMIN_USER}" pass="${4:-$ADMIN_PASS}"
    local base; base="$(basename "$psfile")"
    local mac; mac="$(ps_mac "$name")"
    cp "$psfile" "$STAGING_LINUX/$base"
    guest_mkdirs "$name" "$user" "$pass" || log "warning: mkdir in guest returned nonzero"
    "$VBM" guestcontrol "$name" copyto \
        --username "$user" --password "$pass" \
        "${STAGING_WIN}\\${base}" "C:\\lab\\${base}" 2>&1 | tr -d '\r' | tail -3
    log "running $base on $name (nic1 mac=$mac)"
    "$VBM" guestcontrol "$name" run \
        --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
        --username "$user" --password "$pass" \
        --wait-stdout --wait-stderr --timeout 5400000 \
        -- -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\\lab\\${base}" -Mac "$mac" 2>&1 | tr -d '\r'
}

pull_dir() {
    local name="$1" user="${2:-$ADMIN_USER}" pass="${3:-$ADMIN_PASS}"
    # VBoxManage runs on Windows, so the destination must be a Windows path.
    # Copy into the staging folder on C: first, then into the vault with cp.
    rm -rf "${STAGING_LINUX}/export-${name}"
    "$VBM" guestcontrol "$name" copyfrom \
        --username "$user" --password "$pass" --recursive \
        'C:\lab\export' "${STAGING_WIN}\\export-${name}" 2>&1 | tr -d '\r' | tail -3
    mkdir -p "$EVID"
    if [ -d "${STAGING_LINUX}/export-${name}" ]; then
        cp -f "${STAGING_LINUX}/export-${name}"/* "$EVID"/ 2>/dev/null || true
        log "pulled export from $name -> $EVID"
    else
        log "warning: no export pulled from $name"
    fi
}

# run_as_domain <vm> <windows-path-of-script>: run a guest script as LAB\Administrator
# through a scheduled task, then poll the task output with short guestcontrol
# calls. guestcontrol itself cannot start a domain session on these guests, and a
# single long-running guestcontrol process wedges the session, so the work is
# started asynchronously and watched from the host.
run_as_domain() {
    local name="$1" script_win="$2" timeout_s="${3:-3600}"
    cp ./ps/91-start-as-domain.ps1 "$STAGING_LINUX/91-start-as-domain.ps1"
    "$VBM" guestcontrol "$name" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        "${STAGING_WIN}\\91-start-as-domain.ps1" 'C:\lab\91-start-as-domain.ps1' 2>&1 | tr -d '\r' | tail -2
    log "starting $script_win as LAB\\Administrator on $name"
    "$VBM" guestcontrol "$name" run \
        --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
        --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --wait-stderr --timeout 180000 \
        -- -NoProfile -NonInteractive -ExecutionPolicy Bypass -File 'C:\lab\91-start-as-domain.ps1' \
           -Script "$script_win" 2>&1 | tr -d '\r' | tail -3

    local deadline=$(( $(date +%s) + timeout_s )) out
    while [ "$(date +%s)" -lt "$deadline" ]; do
        out=$("$VBM" guestcontrol "$name" run --exe 'C:\Windows\System32\cmd.exe' \
              --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 40000 \
              -- /c "type C:\\lab\\logs\\task.out" 2>/dev/null | tr -d '\r')
        if printf '%s' "$out" | grep -qE 'RESULT: '; then
            printf '%s\n' "$out" | tail -30
            return 0
        fi
        sleep 30
    done
    log "timeout waiting for $script_win on $name"
    return 1
}

# ------------------------------------------------------------------- dc01 ---
do_config_dc01() {
    do_network >/dev/null
    wait_guest "$DC01_NAME" 600 || die "DC01 guestcontrol not answering"
    push_ps "$DC01_NAME" ./ps/01-dc01-base.ps1
    if ! "$VBM" guestcontrol "$DC01_NAME" run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
          --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 60000 \
          -- -NoProfile -Command "(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { \$_.IPAddress -eq '10.0.0.10' }).IPAddress" \
          2>/dev/null | tr -d '\r' | grep -qx '10.0.0.10'; then
        die "DC01 lab IP not applied"
    fi
    log "DC01 base IP applied, promoting forest"
    local start; start=$(date +%s)
    push_ps "$DC01_NAME" ./ps/02-dc01-promote.ps1 || true   # expected to drop on reboot
    log "promotion triggered, waiting for the DC to come back"
    sleep 45
    wait_guest "$DC01_NAME" 2400 || die "DC01 did not come back after promotion"
    log "DC01 back after $(( ($(date +%s) - start) / 60 )) min, creating users"
    push_ps "$DC01_NAME" ./ps/03-dc01-users.ps1
}

# ------------------------------------------------------------------- ca01 ---
do_config_ca01() {
    wait_guest "$DC01_NAME" 900 || die "DC01 not answering, cannot join CA01"
    wait_guest "$CA01_NAME" 600 || die "CA01 guestcontrol not answering"
    push_ps "$CA01_NAME" ./ps/04-ca01-join.ps1 || true      # expected to drop on reboot
    log "CA01 join triggered, waiting for reboot"
    sleep 60
    wait_guest "$CA01_NAME" 2400 || die "CA01 did not come back after join"
    log "CA01 joined and back, installing AD CS as LAB\\Administrator"
    # copy the ADCS script with the local Administrator, then execute it as the
    # domain admin through a scheduled task.
    cp ./ps/05-ca01-adcs.ps1 "$STAGING_LINUX/05-ca01-adcs.ps1"
    "$VBM" guestcontrol "$CA01_NAME" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        "${STAGING_WIN}\\05-ca01-adcs.ps1" 'C:\lab\05-ca01-adcs.ps1' 2>&1 | tr -d '\r' | tail -2
    run_as_domain "$CA01_NAME" 'C:\lab\05-ca01-adcs.ps1'
    # Publish the CA into NTAuth / RootCA, then reload the KDC, then finish the
    # Web Enrollment binding. Without the KDC restart PKINIT rejects the certs.
    cp ./ps/93-publish-ca.ps1 ./ps/92-fix-webenrollment.ps1 "$STAGING_LINUX/"
    for f in 93-publish-ca.ps1 92-fix-webenrollment.ps1; do
        "$VBM" guestcontrol "$CA01_NAME" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
            "${STAGING_WIN}\\${f}" "C:\\lab\\${f}" >/dev/null 2>&1
    done
    run_as_domain "$CA01_NAME" 'C:\lab\93-publish-ca.ps1'
    push_ps "$DC01_NAME" ./ps/89-restart-kdc.ps1 | tail -5
    run_as_domain "$CA01_NAME" 'C:\lab\92-fix-webenrollment.ps1'
}

# ------------------------------------------------------------------ srv01 ---
do_config_srv01() {
    wait_guest "$DC01_NAME" 900 || die "DC01 not answering, cannot join SRV01"
    wait_guest "$SRV01_NAME" 600 || die "SRV01 guestcontrol not answering"
    push_ps "$SRV01_NAME" ./ps/06-srv01-join.ps1 || true
    log "SRV01 join triggered, waiting for reboot"
    sleep 60
    wait_guest "$SRV01_NAME" 2400 || die "SRV01 did not come back after join"
    log "SRV01 joined"
    "$VBM" guestcontrol "$SRV01_NAME" run --exe 'C:\Windows\System32\cmd.exe' \
        --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 60000 \
        -- /c "mkdir C:\tools 2>nul & echo TOOLS_OK" | tr -d '\r' | tail -2
}

# ----------------------------------------------------------------- export ---
do_export() {
    wait_guest "$DC01_NAME" 300 || die "DC01 not answering"
    "$VBM" guestcontrol "$DC01_NAME" run --exe 'C:\Windows\System32\ipconfig.exe' \
        --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 30000 \
        -- /all 2>&1 | tr -d '\r' > "${EVID}/network-layout-dc01-ipconfig.txt"
    push_ps "$DC01_NAME" ./ps/97-export-dc.ps1 | tail -60
    push_ps "$DC01_NAME" ./ps/96-export-os.ps1 | tail -40
    pull_dir "$DC01_NAME" || true

    wait_guest "$CA01_NAME" 300 || die "CA01 not answering"
    push_ps "$CA01_NAME" ./ps/98-export-ca.ps1 | tail -60
    push_ps "$CA01_NAME" ./ps/96-export-os.ps1 | tail -40
    pull_dir "$CA01_NAME" || true

    wait_guest "$SRV01_NAME" 300 && {
        push_ps "$SRV01_NAME" ./ps/96-export-os.ps1 | tail -40
        pull_dir "$SRV01_NAME" || true
    }

    # VBoxManage machine-readable excerpts for CPU/RAM/NIC/disk
    : > "${EVID}/vbox-showvminfo-excerpt.txt"
    for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do
        {
          echo "=== $vm ==="
          "$VBM" showvminfo "$vm" --machinereadable | tr -d '\r' | \
            grep -E '^(name|VMState|memory|cpus|ostype|firmware|nic[0-9]|hostonlyadapter[0-9]|macaddress[0-9]|nictype[0-9]|natnet[0-9]|"SATA-0-0"|"SATA-ImageUUID|"IDE-0-0"|"IDE-1-0"|snapshot|CurrentSnapshotName)'
        } >> "${EVID}/vbox-showvminfo-excerpt.txt"
    done
    log "export done -> $EVID"
}

# --------------------------------------------------------------- snapshot ---
do_snapshot() {
    for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do
        local st; st="$(vm_state "$vm")"
        if [ "$st" != "poweroff" ]; then
            log "powering off $vm for a clean snapshot (state=$st)"
            "$VBM" controlvm "$vm" acpipowerbutton >/dev/null 2>&1
            local deadline=$(( $(date +%s) + 180 ))
            while [ "$(vm_state "$vm")" != "poweroff" ] && [ "$(date +%s)" -lt "$deadline" ]; do sleep 5; done
            [ "$(vm_state "$vm")" = "poweroff" ] || "$VBM" controlvm "$vm" poweroff >/dev/null 2>&1
        fi
        if "$VBM" snapshot "$vm" list --machinereadable 2>/dev/null | tr -d '\r' | grep -q 'SnapshotName="base-unpatched"'; then
            log "$vm already has snapshot base-unpatched"
        else
            "$VBM" snapshot "$vm" take "base-unpatched" \
                --description "Unpatched lab.local base lab, Block 1, $(date +%d/%m/%Y). Windows Server 2022 eval 10.0.20348.587, Windows Update disabled, NAT unplugged, no ESC misconfiguration applied." \
                | tr -d '\r' | tail -2
        fi
    done
    "$VBM" snapshot "$DC01_NAME" list 2>&1 | tr -d '\r'
}

# ------------------------------------------------------- unplug NAT adapter ---
# The lab must stay on an unpatched baseline. Windows Update is disabled inside
# every guest, and the NAT adapter is additionally unplugged before the snapshot
# so nothing can reach the internet even if a policy is reverted.
# Later waves re-plug it with: VBoxManage modifyvm <vm> --cableconnected2 on
do_unplug_nat() {
    for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do
        "$VBM" modifyvm "$vm" --cableconnected2 off >/dev/null 2>&1
        log "$vm: NAT adapter (nic2) unplugged"
    done
}

do_plug_nat() {
    for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do
        "$VBM" modifyvm "$vm" --cableconnected2 on >/dev/null 2>&1
        log "$vm: NAT adapter (nic2) plugged"
    done
}

# ----------------------------------------------------------------- status ---
do_status() {
    for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do
        printf '%-12s %-10s ' "$vm" "$(vm_state "$vm")"
        "$VBM" showvminfo "$vm" --machinereadable 2>/dev/null | tr -d '\r' | \
            sed -n 's/^memory="\(.*\)"/ram=\1MB /p' | tr -d '\n'
        "$VBM" showvminfo "$vm" --machinereadable 2>/dev/null | tr -d '\r' | \
            sed -n 's/^cpus="\(.*\)"/cpus=\1 /p' | tr -d '\n'
        echo
    done
    echo "--- reachability from WSL ---"
    for ip in "$DC01_IP" "$CA01_IP" "$SRV01_IP"; do
        if timeout 4 bash -c "echo > /dev/tcp/${ip}/445" 2>/dev/null; then echo "$ip:445 open"; else echo "$ip:445 closed/unreachable"; fi
    done
}

case "${1:-}" in
    network)     do_network ;;
    run)         wait_guest "${2:-$DC01_NAME}" 600 "${4:-$ADMIN_USER}" "${5:-$ADMIN_PASS}" \
                   && push_ps "$2" "$3" "${4:-$ADMIN_USER}" "${5:-$ADMIN_PASS}" ;;
    create)      do_create ;;
    install)     do_install "${2:-all}" ;;
    wait)        wait_guest "${2:-$DC01_NAME}" "${3:-1800}" ;;
    config-dc01) do_config_dc01 ;;
    config-ca01) do_config_ca01 ;;
    config-srv01) do_config_srv01 ;;
    export)      do_export ;;
    snapshot)    do_snapshot ;;
    unplug-nat)  do_unplug_nat ;;
    plug-nat)    do_plug_nat ;;
    status)      do_status ;;
    all)
        do_network; do_create; do_install all
        do_config_dc01; do_config_ca01; do_config_srv01
        do_export; do_unplug_nat; do_snapshot ;;
    *) sed -n '2,20p' "$0"; exit 1 ;;
esac
