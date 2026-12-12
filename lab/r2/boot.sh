#!/usr/bin/env bash
# boot.sh - restore esc-full on DC01/CA01/SRV01, tune, boot one at a time, start Kali.
# Usage: ./r2/boot.sh
set -uo pipefail
cd "$(dirname "$0")/.."
source ./00-lab-vars.sh
LOG=/opt/adcs-lab/evidence/05-retests/r2
mkdir -p "$LOG"
log() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*" | tee -a "$LOG/00-boot.log"; }
vm_state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }
wait_guest() {
    local vm="$1" d=$(( $(date +%s) + 1200 ))
    while [ "$(date +%s)" -lt "$d" ]; do
        if "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\cmd.exe' \
             --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 20000 \
             -- /c echo GUEST_READY 2>/dev/null | tr -d '\r' | grep -q GUEST_READY; then return 0; fi
        sleep 15
    done
    return 1
}

for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do
    [ "$(vm_state "$vm")" = "poweroff" ] || { log "$vm not poweroff ($(vm_state "$vm"))"; exit 1; }
done

for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do
    snap="esc-full"; [ "$vm" = "$SRV01_NAME" ] && snap="esc-full-rsat"
    log "$vm: restore $snap"
    "$VBM" snapshot "$vm" restore "$snap" 2>&1 | tr -d '\r' | tail -1 | tee -a "$LOG/00-boot.log"
    "$VBM" discardstate "$vm" >/dev/null 2>&1 || true
    "$VBM" modifyvm "$vm" --cpus 1 --paravirtprovider hyperv --large-pages off 2>&1 | tr -d '\r' | tee -a "$LOG/00-boot.log"
done

for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do
    log "$vm: start headless"
    "$VBM" startvm "$vm" --type headless >/dev/null 2>&1 || log "$vm startvm nonzero"
    wait_guest "$vm" && log "$vm: guest ready" || { log "$vm: GUEST TIMEOUT"; exit 1; }
    sleep 45
done

log "Kali: start"
"$VBM" startvm kali-linux-2025.2 --type headless >/dev/null 2>&1 || true
ASKPASS=/tmp/adcs-lab/askpass.sh
printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"
for i in $(seq 1 60); do
    SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10 \
      kali@10.0.1.154 'echo KALI_READY' 2>/dev/null | grep -q KALI_READY && { log "Kali ready"; break; }
    sleep 5
done
log "boot complete; snapshots:"
for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do
    printf '%s: ' "$vm"; "$VBM" snapshot "$vm" list --machinereadable 2>/dev/null | sed -n 's/^CurrentSnapshotName="\(.*\)"/\1/p'
done | tee -a "$LOG/00-boot.log"
df -h / | tail -1 | tee -a "$LOG/00-boot.log"
