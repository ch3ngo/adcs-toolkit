#!/usr/bin/env bash
# 2C-wait-install.sh - wait for an already started CU install on one guest,
# then wait for the expected UBR and run the verification.
#
# Used when the installer was started by hand or when a driver exited during
# the log race. Does NOT start the task again.
#
# Usage: ./2C-wait-install.sh <VM> <KB> <expected-UBR> <tag> [max-install-min]
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh

VM="${1:?VM}"; KB="${2:?KB}"; UBR="${3:?UBR}"; TAG="${4:?TAG}"; MAXMIN="${5:-90}"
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

ubr() {
    gc 60000 -Command "(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR" \
        | grep -E '^[0-9]+$' | tail -1
}

log "$VM: polling install log for $KB (max ${MAXMIN} min)"
RESULT=$(timeout $(( MAXMIN * 60 )) bash -c '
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
log "$VM: ${RESULT:-<poll timed out>}"
printf '%s' "$RESULT" | grep -q 'INSTALL_RESULT=OK' || { log "$VM: install did not succeed"; exit 1; }

log "$VM: waiting for UBR $UBR (max 45 min)"
deadline=$(( $(date +%s) + 2700 )); ok=0
while [ "$(date +%s)" -lt "$deadline" ]; do
    sleep 25
    cur=$(ubr)
    if [ "$cur" = "$UBR" ]; then ok=1; break; fi
    log "$VM: UBR now ${cur:-<guest down>}"
done
[ "$ok" -eq 1 ] || { log "$VM: UBR never reached $UBR"; exit 1; }

cp "ps/2C-11-verify-patch.ps1" "$STAGE_LINUX/2C-11-verify-patch.ps1"
"$VBM" guestcontrol "$VM" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    "${STAGE_WIN}\\2C-11-verify-patch.ps1" 'C:\lab\2C-11-verify-patch.ps1' >/dev/null 2>&1
log "$VM: verifying"
gc 300000 -Command "& 'C:\lab\2C-11-verify-patch.ps1' -Tag '$TAG' -ExpectedUbr $UBR" | tee "/tmp/adcs-lab/verify-$VM-$TAG.log" | tail -40

"$VBM" guestcontrol "$VM" copyfrom --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    "C:\\lab\\export\\2C-verify-${VM#ESC-}-$TAG.txt" "${STAGE_WIN}\\verify-${VM}-$TAG.txt" >/dev/null 2>&1 || true
cp "${STAGE_LINUX}/verify-${VM}-$TAG.txt" "$EVID/2C-verify-${VM}-$TAG.txt" 2>/dev/null || true
log "$VM: done"
