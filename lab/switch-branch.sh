#!/usr/bin/env bash
# switch-branch.sh - restore one snapshot on DC01, CA01 and SRV01, start them
# headless and wait for the guest agents.
#
# Usage: ./switch-branch.sh <snapshot>
# Example: ./switch-branch.sh esc-full
#          ./switch-branch.sh patched-3932
#
# The VMs are cleanly shut down first if they are running. A snapshot restore
# needs the VM powered off. Press CTRL-C to stop waiting for a guest; the VMs
# are left running headless.
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh

SNAP="${1:?snapshot name}"
VMS=("$DC01_NAME" "$CA01_NAME" "$SRV01_NAME")

# Per-VM snapshot names. The DC-only branch keeps CA01 and SRV01 on esc-full.
SNAP_DC01="${SNAP_DC01:-$SNAP}"
SNAP_CA01="${SNAP_CA01:-$SNAP}"
SNAP_SRV01="${SNAP_SRV01:-$SNAP}"
if [ "$SNAP" = "patched-0707-dconly" ]; then
    SNAP_CA01="esc-full"
    SNAP_SRV01="esc-full"
fi
# Wave 3 block 2 added RSAT AD tooling to SRV01 and re-baselined that VM only
# (esc-full-rsat, 02/12/2026). DC01 and CA01 stay on esc-full, so "esc-full"
# resolves to the newer SRV01 snapshot when it exists.
if [ "$SNAP" = "esc-full" ]; then
    if "$VBM" snapshot "$SRV01_NAME" list --machinereadable 2>/dev/null | tr -d '\r' \
         | grep -q 'SnapshotName="esc-full-rsat"'; then
        SNAP_SRV01="esc-full-rsat"
    fi
fi
snap_for() {
    case "$1" in
        "$DC01_NAME") echo "$SNAP_DC01" ;;
        "$CA01_NAME") echo "$SNAP_CA01" ;;
        "$SRV01_NAME") echo "$SNAP_SRV01" ;;
    esac
}

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

vm_state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | sed -n 's/^VMState="\(.*\)"/\1/p'; }

shutdown_vm() {
    local vm="$1"
    local st; st=$(vm_state "$vm")
    case "$st" in
        poweroff) return 0 ;;
        running|paused)
            log "$vm: clean shutdown (state $st)"
            "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\shutdown.exe' \
                --username "$ADMIN_USER" --password "$ADMIN_PASS" \
                --wait-stdout --timeout 30000 -- /s /t 0 /f >/dev/null 2>&1 || true
            local deadline=$(( $(date +%s) + 240 ))
            while [ "$(vm_state "$vm")" != "poweroff" ] && [ "$(date +%s)" -lt "$deadline" ]; do sleep 5; done
            if [ "$(vm_state "$vm")" != "poweroff" ]; then
                log "$vm: guest did not power off, forcing"
                "$VBM" controlvm "$vm" poweroff >/dev/null 2>&1 || true
                sleep 3
            fi
            ;;
        *) log "$vm: state $st, forcing poweroff"; "$VBM" controlvm "$vm" poweroff >/dev/null 2>&1 || true; sleep 3 ;;
    esac
}

for vm in "${VMS[@]}"; do
    shutdown_vm "$vm"
    snap="$(snap_for "$vm")"
    log "$vm: restore $snap"
    if ! "$VBM" snapshot "$vm" restore "$snap" 2>&1 | tr -d '\r' | tail -2; then
        log "$vm: restore failed"; exit 1
    fi
done

for vm in "${VMS[@]}"; do
    log "$vm: start headless"
    "$VBM" startvm "$vm" --type headless >/dev/null 2>&1 || log "$vm: startvm returned nonzero"
done

log "waiting for guest agents (max 20 min each)"
for vm in "${VMS[@]}"; do
    deadline=$(( $(date +%s) + 1200 )); up=0
    while [ "$(date +%s)" -lt "$deadline" ]; do
        if "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\cmd.exe' \
             --username "$ADMIN_USER" --password "$ADMIN_PASS" \
             --wait-stdout --timeout 20000 -- /c echo GUEST_READY 2>/dev/null \
             | tr -d '\r' | grep -q GUEST_READY; then up=1; break; fi
        sleep 15
    done
    [ "$up" -eq 1 ] && log "$vm: guest ready" || log "$vm: GUEST TIMEOUT"
done

log "current snapshot per VM:"
for vm in "${VMS[@]}"; do
    printf '%s: ' "$vm"
    "$VBM" snapshot "$vm" list --machinereadable 2>/dev/null | sed -n 's/^CurrentSnapshotName="\(.*\)"/\1/p'
done
