#!/usr/bin/env bash
# cleanup2-step3-watch.sh - take over a running KB5136487 install on DC01,
# wait for the reboot/UBR, verify and snapshot patched-latest.
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh
LOG=/tmp/adcs-lab/cleanup2-3watch-dc01.log
EVID=/opt/adcs-lab/evidence/02-config/2C/patched-latest
mkdir -p "$EVID"
: > "$LOG"
log() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*" | tee -a "$LOG"; }
vm_state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }
gc() { local vm="$1"; shift; "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --wait-stderr --timeout "${1:-120000}" -- -NoProfile -NonInteractive -ExecutionPolicy Bypass "${@:2}" 2>&1 | tr -d '\r'; }
push_to() { cp "$2" "$STAGING_LINUX/$(basename "$2")"; "$VBM" guestcontrol "$1" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" "${STAGING_WIN}\\$(basename "$2")" "C:\\lab\\$(basename "$2")" >/dev/null 2>&1; }
freegb() { df -BG / | tail -1 | awk '{print $4}' | tr -d G; }

L="/opt/virtualbox VMs/adcs-lab/ESC-DC01/Logs/VBox.log"
BASE=$(grep -ac 'VMMDev: Guest Log: BIOS: VirtualBox' "$L" 2>/dev/null || echo 0)
START=$(date +%s)
log "takeover: base boot markers=$BASE free=$(freegb)GB"
[ "$(vm_state "$DC01_NAME")" = running ] || { log "DC01 not running"; exit 1; }

UBR=5873
DEADLINE=$(( START + 10800 ))
PHASE=wait_reboot
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
    boots=$(grep -ac 'VMMDev: Guest Log: BIOS: VirtualBox' "$L" 2>/dev/null || echo 0)
    EL=$(( $(date +%s) - START ))
    if [ "$PHASE" = wait_reboot ]; then
        if [ "$boots" -gt "$BASE" ]; then log "reboot marker seen boots=$boots elapsed=${EL}s"; PHASE=ubr; continue; fi
        if [ "$EL" -ge 3000 ]; then log "no boot marker after ${EL}s, starting UBR polls anyway"; PHASE=ubr; continue; fi
        log "boots=$boots elapsed=${EL}s waiting for reboot marker"
        sleep 60
    else
        out=$(gc "$DC01_NAME" 90000 -Command "(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR; (Get-Content C:\lab\logs\2C-online-cu.log -Tail 2 -ErrorAction SilentlyContinue) -join ' | '" 2>/dev/null)
        u=$(printf '%s\n' "$out" | grep -E '^[0-9]+$' | tail -1)
        t=$(printf '%s\n' "$out" | grep -a '|' | tail -1)
        log "UBR=${u:-<none>} log=${t:-<none>} elapsed=${EL}s boots=$boots"
        if [ "${u:-}" = "$UBR" ]; then PHASE=done; break; fi
        sleep 300
    fi
done

if [ "$PHASE" != done ]; then log "RESULT=CEILING_NO_UBR free=$(freegb)"; exit 2; fi
log "UBR 5873 reached"

push_to "$DC01_NAME" ps/2C-11-verify-patch.ps1
log "verify"
gc "$DC01_NAME" 300000 -Command "& 'C:\lab\2C-11-verify-patch.ps1' -Tag 'patched-latest' -ExpectedUbr 5873" | tee "$EVID/2C-verify-ESC-DC01-patched-latest.txt" | tail -30

log "shutdown + settings restore"
gc "$DC01_NAME" 60000 -Command "Stop-Computer -Force" >/dev/null 2>&1 || true
for i in $(seq 1 48); do [ "$(vm_state "$DC01_NAME")" = poweroff ] && break; sleep 5; done
[ "$(vm_state "$DC01_NAME")" = poweroff ] || "$VBM" controlvm "$DC01_NAME" poweroff >/dev/null 2>&1
"$VBM" modifyvm "$DC01_NAME" --cpus 2 --paravirtprovider default --large-pages on
log "settings: $("$VBM" showvminfo "$DC01_NAME" --machinereadable | grep -E '^(cpus|paravirtprovider|largepages)=' | tr '\n' ' ')"
log "snapshot patched-latest on DC01"
"$VBM" snapshot "$DC01_NAME" take patched-latest --description "KB5136487 UBR 5873, tuned install, verified" 2>&1 | tr -d '\r' | tail -1 | tee -a "$LOG"
log "free after DC01: $(freegb) GB"
log DONE
