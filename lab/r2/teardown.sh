#!/usr/bin/env bash
# teardown.sh - shut the lab down and restore the esc-full baselines.
set -uo pipefail
cd "$(dirname "$0")/.."
source ./00-lab-vars.sh
E=/opt/adcs-lab/evidence/05-retests/r2
LOG="$E/99-teardown.txt"
mkdir -p "$E"
log(){ printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*" | tee -a "$LOG"; }
vm_state(){ "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }
for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do
  log "$vm: shutdown"
  "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
    --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 30000 \
    -- -NoProfile -Command "Stop-Computer -Force" >/dev/null 2>&1 || true
  d=$(( $(date +%s) + 240 ))
  while [ "$(date +%s)" -lt "$d" ] && [ "$(vm_state "$vm")" != "poweroff" ]; do sleep 5; done
  [ "$(vm_state "$vm")" = "poweroff" ] || { log "$vm: forcing poweroff"; "$VBM" controlvm "$vm" poweroff >/dev/null 2>&1; sleep 5; }
done
"$VBM" controlvm kali-linux-2025.2 acpipowerbutton >/dev/null 2>&1 || true
for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do
  snap="esc-full"; [ "$vm" = "$SRV01_NAME" ] && snap="esc-full-rsat"
  log "$vm: restore $snap"
  "$VBM" snapshot "$vm" restore "$snap" 2>&1 | tr -d '\r' | tail -1 | tee -a "$LOG"
  "$VBM" discardstate "$vm" >/dev/null 2>&1 || true
done
for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME" kali-linux-2025.2; do
  st=$(vm_state "$vm"); log "$vm state=$st"
  [ "$st" = "poweroff" ] || { "$VBM" controlvm "$vm" poweroff >/dev/null 2>&1; sleep 2; log "$vm state now=$(vm_state "$vm")"; }
done
log "disk: $(df -h / | tail -1)"
log "snapshots:"
for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do printf '%s: ' "$vm"; "$VBM" snapshot "$vm" list --machinereadable 2>/dev/null | sed -n 's/^CurrentSnapshotName="\(.*\)"/\1/p'; done | tee -a "$LOG"
