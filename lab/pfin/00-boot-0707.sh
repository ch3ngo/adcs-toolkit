#!/usr/bin/env bash
# 4bc/00-boot-esc-full.sh - restore esc-full on DC01/CA01 and patched-0707 on
# SRV01, apply the NEM tuning after the restore, then boot one guest at a time.
# Kali is started last. Log to stdout; caller redirects.
set -uo pipefail
cd "$(dirname "$0")/.."
source ./00-lab-vars.sh

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
vm_state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }

snap_of() {
    case "$1" in
        "$DC01_NAME") echo patched-0707 ;;
        "$CA01_NAME") echo patched-0707 ;;
        "$SRV01_NAME") echo esc-full-rsat ;;
    esac
}

for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do
    st=$(vm_state "$vm")
    if [ "$st" != "poweroff" ]; then
        log "$vm: state $st, forcing poweroff"
        "$VBM" controlvm "$vm" poweroff >/dev/null 2>&1 || true
        sleep 3
    fi
done

for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do
    snap=$(snap_of "$vm")
    log "$vm: restore $snap"
    "$VBM" snapshot "$vm" restore "$snap" 2>&1 | tr -d '\r' | tail -1
    # esc-full snapshots carry a .sav; drop it before touching settings
    "$VBM" discardstate "$vm" >/dev/null 2>&1 || true
    # NEM tuning: a restore also restores the VM settings
    "$VBM" modifyvm "$vm" --cpus 1 --paravirtprovider hyperv --large-pages off
    log "$vm: tuned -> $("$VBM" showvminfo "$vm" --machinereadable | tr -d '\r' | sed -n 's/^cpus="\(.*\)"/cpus=\1/p;s/^paravirtprovider="\(.*\)"/paravirt=\1/p' | tr '\n' ' ')"
done

wait_guest() {
    local vm="$1" deadline=$(( $(date +%s) + 1200 ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        if "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\cmd.exe' \
             --username "$ADMIN_USER" --password "$ADMIN_PASS" \
             --wait-stdout --timeout 20000 -- /c echo GUEST_READY 2>/dev/null \
             | tr -d '\r' | grep -q GUEST_READY; then log "$vm: guest ready"; return 0; fi
        sleep 15
    done
    log "$vm: GUEST TIMEOUT"; return 1
}

for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do
    log "$vm: start headless"
    "$VBM" startvm "$vm" --type headless >/dev/null 2>&1 || log "$vm: startvm nonzero"
    sleep 15
    wait_guest "$vm"
done

if [ "$(vm_state kali-linux-2025.2)" != "running" ]; then
    log "kali: start headless"
    "$VBM" startvm kali-linux-2025.2 --type headless >/dev/null 2>&1 || log "kali: startvm nonzero"
fi
ASKPASS=/tmp/adcs-lab/askpass.sh
printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"
deadline=$(( $(date +%s) + 300 ))
until SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 kali@10.0.1.154 'echo KALI_READY' 2>/dev/null | grep -q KALI_READY; do
    [ "$(date +%s)" -ge "$deadline" ] && { log "kali: SSH TIMEOUT"; break; }
    sleep 10
done
log "kali: ready (or timed out above)"
log "DONE"
