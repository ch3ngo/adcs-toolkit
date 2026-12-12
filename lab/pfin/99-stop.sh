#!/usr/bin/env bash
# 99-stop.sh - power off Kali and the guests, restore the resting snapshots,
# apply the NEM tuning to the powered-off VMs, confirm poweroff, record disk.
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh

log() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }
vm_state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }

shutdown_vm() {
    local vm="$1" st; st=$(vm_state "$vm")
    [ "$st" = "poweroff" ] && return 0
    "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\shutdown.exe' \
        --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        --wait-stdout --timeout 30000 -- /s /t 0 /f >/dev/null 2>&1 || true
    local d=$(( $(date +%s) + 240 ))
    while [ "$(vm_state "$vm")" != "poweroff" ] && [ "$(date +%s)" -lt "$d" ]; do sleep 5; done
    [ "$(vm_state "$vm")" = "poweroff" ] || { log "$vm: forcing off"; "$VBM" controlvm "$vm" poweroff >/dev/null 2>&1 || true; sleep 3; }
}

# Kali has no guestcontrol; ACPI power button then force if needed.
if [ "$(vm_state kali-linux-2025.2)" = "running" ]; then
    log "kali: ACPI shutdown"
    "$VBM" controlvm kali-linux-2025.2 acpipowerbutton >/dev/null 2>&1 || true
    d=$(( $(date +%s) + 120 ))
    while [ "$(vm_state kali-linux-2025.2)" = "running" ] && [ "$(date +%s)" -lt "$d" ]; do sleep 5; done
    if [ "$(vm_state kali-linux-2025.2)" = "running" ]; then
        log "kali: forcing off"; "$VBM" controlvm kali-linux-2025.2 poweroff >/dev/null 2>&1 || true
    fi
fi

for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do shutdown_vm "$vm"; done

for pair in "$DC01_NAME:esc-full" "$CA01_NAME:esc-full" "$SRV01_NAME:esc-full-rsat"; do
    vm="${pair%%:*}"; snap="${pair#*:}"
    log "$vm: restore $snap"
    "$VBM" snapshot "$vm" restore "$snap" 2>&1 | tr -d '\r' | tail -1
    "$VBM" discardstate "$vm" >/dev/null 2>&1 || true
    "$VBM" modifyvm "$vm" --cpus 1 --paravirtprovider hyperv --large-pages off
done

log "final state"
for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME" kali-linux-2025.2; do
    printf '%s state=%s snap=%s\n' "$vm" "$(vm_state "$vm")" \
        "$("$VBM" showvminfo "$vm" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^CurrentSnapshotName="\(.*\)"/\1/p')"
done
log "C free:"; df -h / | tail -1
log "STOP_DONE"
