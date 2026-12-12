#!/usr/bin/env bash
# Item 22: decoded certutil -getreg CA\InterfaceFlags for the four ESC11
# states 0x641 / 0x441 / 0x449 / 0x443, with the exact-value writer, then
# restore 0x641.
set -uo pipefail
BR="${BR:-patched-3932}"
. "$(dirname "$0")/lib.sh"
OUT="$EVID/22"; mkdir -p "$OUT"; cd "$LAB"
push "$CA01_NAME" ps/W3D-05-ca01-interfaceflags.ps1
: > "$OUT/run.log"

for pair in "0x641:1601" "0x441:1089" "0x449:1097" "0x443:1091"; do
    hex="${pair%%:*}"; dec="${pair##*:}"
    log "InterfaceFlags $hex ($dec)"
    gc "$CA01_NAME" 180000 -Command "& 'C:\lab\W3D-05-ca01-interfaceflags.ps1' -Value $dec" | tee "$OUT/set-$hex.txt"
    gc "$CA01_NAME" 120000 -Command "certutil -config 'CA01.lab.local\LAB-CA01-CA' -getreg CA\InterfaceFlags; certutil -getreg CA\InterfaceFlags" | tee "$OUT/getreg-$hex.txt"
done
log "restore 0x641"
gc "$CA01_NAME" 180000 -Command "& 'C:\lab\W3D-05-ca01-interfaceflags.ps1' -Value 1601" | tail -10 | tee "$OUT/restore.txt"

{
  echo "item22 InterfaceFlags decoded capture, branch=$BR, date=$(date '+%d/%m/%Y %H:%M:%S')"
  for hex in 0x641 0x441 0x449 0x443; do
    echo "======== $hex ========"
    grep -aE 'InterfaceFlags|IF_|REG_DWORD|certutil' "$OUT/getreg-$hex.txt" 2>/dev/null
  done
} > "$OUT/summary.txt"
cat "$OUT/summary.txt"
echo "RESULT: ITEM22_DONE"
