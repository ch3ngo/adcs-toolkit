#!/usr/bin/env bash
# 4bc/99-stop-restore.sh - clean shutdown, restore esc-full / esc-full-rsat,
# leave everything powered off with the NEM tuning applied.
set -uo pipefail
cd "$(dirname "$0")/.."
source ./00-lab-vars.sh

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
vm_state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }

shutdown_vm() {
    local vm="$1" st deadline
    st=$(vm_state "$vm")
    [ "$st" = "poweroff" ] && { log "$vm: already off"; return 0; }
    if [ "$st" = "running" ]; then
        log "$vm: guest shutdown"
        "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\shutdown.exe' \
            --username "$ADMIN_USER" --password "$ADMIN_PASS" \
            --wait-stdout --timeout 30000 -- /s /t 0 /f >/dev/null 2>&1 || true
        deadline=$(( $(date +%s) + 240 ))
        while [ "$(vm_state "$vm")" != "poweroff" ] && [ "$(date +%s)" -lt "$deadline" ]; do sleep 5; done
    fi
    if [ "$(vm_state "$vm")" != "poweroff" ]; then
        log "$vm: forcing poweroff"
        "$VBM" controlvm "$vm" poweroff >/dev/null 2>&1 || true
        sleep 3
    fi
}

for vm in "$SRV01_NAME" "$CA01_NAME" "$DC01_NAME"; do shutdown_vm "$vm"; done
shutdown_vm kali-linux-2025.2

for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do
    snap=esc-full
    [ "$vm" = "$SRV01_NAME" ] && snap=esc-full-rsat
    log "$vm: restore $snap"
    "$VBM" snapshot "$vm" restore "$snap" 2>&1 | tr -d '\r' | tail -1
    "$VBM" discardstate "$vm" >/dev/null 2>&1 || true
    "$VBM" modifyvm "$vm" --cpus 1 --paravirtprovider hyperv --large-pages off
done
log "final state"
"$VBM" list runningvms
for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME" kali-linux-2025.2; do
    printf '%s: %s\n' "$vm" "$("$VBM" showvminfo "$vm" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^CurrentSnapshotName="\(.*\)"/\1/p')"
done
log "disk"; df -h / | tail -1
