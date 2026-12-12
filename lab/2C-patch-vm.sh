#!/usr/bin/env bash
# 2C-patch-vm.sh - install one cumulative update on one guest, wait for the
# reboot and the expected UBR, then run the Wave 2C verification.
#
# Usage: ./2C-patch-vm.sh <VM> <KB> <msu-file-name> <expected-UBR> <tag>
# Example: ./2C-patch-vm.sh ESC-DC01 KB5013944 windows10.0-kb5013944-x64_....msu 707 patched-0707
#
# The install runs as a SYSTEM scheduled task (2C-09/2C-10), so no guestcontrol
# session is held across the 10-30 minute install. The log is polled with short
# reads, then the expected UBR is awaited with a bounded loop.
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh

VM="${1:?VM}"; KB="${2:?KB}"; MSU="${3:?MSU}"; UBR="${4:?UBR}"; TAG="${5:?TAG}"; METHOD="${6:-wusa}"
STAGE_LINUX="${LAB_BASE}/staging"
STAGE_WIN="${LAB_BASE_WIN}\\staging"
EVID="/opt/adcs-lab/evidence/02-config/2C/${TAG}"
mkdir -p "$EVID"

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

gc() {
    "$VBM" guestcontrol "$VM" run \
        --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
        --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        --wait-stdout --wait-stderr --timeout "${1:-120000}" \
        -- -NoProfile -NonInteractive -ExecutionPolicy Bypass "${@:2}" 2>&1 | tr -d '\r'
}

wait_guest() {
    local deadline=$(( $(date +%s) + ${1:-1800} ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        if "$VBM" guestcontrol "$VM" run --exe 'C:\Windows\System32\cmd.exe' \
             --username "$ADMIN_USER" --password "$ADMIN_PASS" \
             --wait-stdout --timeout 20000 -- /c echo GUEST_READY 2>/dev/null \
             | tr -d '\r' | grep -q GUEST_READY; then return 0; fi
        sleep 20
    done
    return 1
}

ubr() {
    gc 60000 -Command "(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR" \
        | grep -E '^[0-9]+$' | tail -1
}

# --- ensure the scripts are on the guest ---
for f in 2C-09-start-install.ps1 2C-10-install-cu.ps1 2C-11-verify-patch.ps1; do
    cp "ps/$f" "$STAGE_LINUX/$f"
    "$VBM" guestcontrol "$VM" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        "${STAGE_WIN}\\$f" "C:\\lab\\$f" >/dev/null 2>&1 || { log "copy failed: $f"; exit 1; }
done

wait_guest 1800 || { log "$VM: guest did not answer"; exit 1; }
log "$VM: start $KB -> UBR $UBR (tag $TAG), UBR now $(ubr)"

# --- start the install task ---
gc 120000 -Command "& 'C:\lab\2C-09-start-install.ps1' -Msu '$MSU' -Kb '$KB' -ExpectedUbr $UBR -Method $METHOD -Tag '$TAG'"

# --- poll the install log, bounded to 90 minutes ---
log "$VM: waiting for INSTALL_RESULT (max 90 min)"
RESULT=$(timeout 5400 bash -c '
  vbm="$1"; vm="$2"; kb="$3"
  while true; do
    out=$("$vbm" guestcontrol "$vm" run --exe "C:\\Windows\\System32\\cmd.exe" \
          --username Administrator --password "P@ssw0rd" --wait-stdout --timeout 30000 \
          -- /c "type C:\\lab\\logs\\2C-install-$kb.log" 2>/dev/null | tr -d "\r")
    if printf "%s" "$out" | grep -q "INSTALL_RESULT="; then
      printf "%s" "$out" | grep "INSTALL_RESULT=" | tail -1
      exit 0
    fi
    sleep 30
  done
' _ "$VBM" "$VM" "$KB")
if [ -z "$RESULT" ]; then log "$VM: install log poll timed out"; exit 1; fi
log "$VM: $RESULT"
if ! printf '%s' "$RESULT" | grep -q 'INSTALL_RESULT=OK'; then
    log "$VM: install failed, not rebooting further"
    exit 1
fi

# --- wait for the reboot to finish and the UBR to match, bounded to 45 min ---
log "$VM: waiting for reboot and UBR $UBR (max 45 min)"
OK=0
deadline=$(( $(date +%s) + 2700 ))
while [ "$(date +%s)" -lt "$deadline" ]; do
    sleep 25
    cur=$(ubr)
    if [ "$cur" = "$UBR" ]; then OK=1; break; fi
    log "$VM: UBR now ${cur:-<guest down>}"
done
if [ "$OK" -ne 1 ]; then log "$VM: UBR never reached $UBR"; exit 1; fi
log "$VM: UBR $UBR reached"

# --- verification ---
cp "ps/2C-11-verify-patch.ps1" "$STAGE_LINUX/2C-11-verify-patch.ps1"
"$VBM" guestcontrol "$VM" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    "${STAGE_WIN}\\2C-11-verify-patch.ps1" 'C:\lab\2C-11-verify-patch.ps1' >/dev/null 2>&1
log "$VM: running 2C-11-verify-patch.ps1"
gc 300000 -Command "& 'C:\lab\2C-11-verify-patch.ps1' -Tag '$TAG' -ExpectedUbr $UBR" | tee "/tmp/adcs-lab/verify-$VM-$TAG.log" | tail -40

"$VBM" guestcontrol "$VM" copyfrom --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    "C:\\lab\\export\\2C-verify-${VM#ESC-}-$TAG.txt" "C:\\labdata\\VirtualBox VMs\\adcs-lab\\staging\\verify-${VM}-$TAG.txt" >/dev/null 2>&1 || true
cp "${STAGE_LINUX}/verify-${VM}-$TAG.txt" "$EVID/2C-verify-${VM}-$TAG.txt" 2>/dev/null || true
log "$VM: done, evidence in $EVID"
