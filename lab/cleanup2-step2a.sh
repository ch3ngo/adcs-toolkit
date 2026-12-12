#!/usr/bin/env bash
# cleanup2-step2a.sh - capture the clean CertSvc SDDL from base-unpatched CA01.
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh
LOG=/tmp/adcs-lab/cleanup2-2a.log
: > "$LOG"
log() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*" | tee -a "$LOG"; }
vm_state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }
wait_guest() {
    local vm="$1" d=$(( $(date +%s) + 1200 ))
    while [ "$(date +%s)" -lt "$d" ]; do
        "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\cmd.exe' \
            --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 20000 \
            -- /c echo GUEST_READY 2>/dev/null | tr -d '\r' | grep -q GUEST_READY && return 0
        sleep 15
    done
    return 1
}
gc() { local vm="$1"; shift; "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
    --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --wait-stderr --timeout "${1:-180000}" \
    -- -NoProfile -NonInteractive -ExecutionPolicy Bypass "${@:2}" 2>&1 | tr -d '\r'; }

[ "$(vm_state "$CA01_NAME")" = poweroff ] || { log "CA01 not poweroff"; exit 1; }
log "CA01 restore base-unpatched"
"$VBM" snapshot "$CA01_NAME" restore base-unpatched 2>&1 | tr -d '\r' | tail -1 | tee -a "$LOG"
"$VBM" discardstate "$CA01_NAME" >/dev/null 2>&1 || true
"$VBM" startvm "$CA01_NAME" --type headless >/dev/null 2>&1
wait_guest "$CA01_NAME" || { log "CA01 timeout"; exit 1; }
log "CA01 ready"

cp ps/cleanup2-01-ca01-svc-sddl.ps1 "$STAGING_LINUX/"
"$VBM" guestcontrol "$CA01_NAME" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    "${STAGING_WIN}\\cleanup2-01-ca01-svc-sddl.ps1" 'C:\lab\cleanup2-01-ca01-svc-sddl.ps1' >/dev/null 2>&1 || { log "copy failed"; exit 1; }
log "run reference capture"
gc "$CA01_NAME" 180000 -Command "& 'C:\lab\cleanup2-01-ca01-svc-sddl.ps1'" | tail -40 | tee -a "$LOG"

"$VBM" guestcontrol "$CA01_NAME" copyfrom --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    'C:\lab\export\cleanup2-base-ca01.txt' "${STAGING_WIN}\\cleanup2-base-ca01.txt" >/dev/null 2>&1 \
    && cp "$STAGING_LINUX/cleanup2-base-ca01.txt" "/opt/adcs-lab/evidence/02-config/cleanup2-base-ca01.txt"
log "copied reference"

gc "$CA01_NAME" 60000 -Command "Stop-Computer -Force" >/dev/null 2>&1 || true
for i in $(seq 1 36); do [ "$(vm_state "$CA01_NAME")" = poweroff ] && break; sleep 5; done
[ "$(vm_state "$CA01_NAME")" = poweroff ] || "$VBM" controlvm "$CA01_NAME" poweroff >/dev/null 2>&1
log "CA01 state=$(vm_state "$CA01_NAME")"
log "DONE"
