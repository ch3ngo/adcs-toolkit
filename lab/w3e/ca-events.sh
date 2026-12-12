#!/usr/bin/env bash
# ca-events.sh - pull the CA-side 4886/4887 window for a label.
#   ./w3e/ca-events.sh esc9 30
# Copies certlog/scripts/Export-AdcsEvents.ps1 to CA01 and runs it there,
# then pulls the CSVs into evidence/03-attacks/<block>/events/ca01/.
set -uo pipefail
cd "$(dirname "$0")/.."
source ./00-lab-vars.sh
source ./w3e/lib.sh
LABEL="${1:?label}"; MIN="${2:-30}"
DEST="../evidence/03-attacks/$LABEL/events/ca01"
mkdir -p "$DEST" "$STAGING_LINUX"
cp ../certlog/scripts/Export-AdcsEvents.ps1 "$STAGING_LINUX/Export-AdcsEvents.ps1"
for try in 1 2 3; do
  "$VBM" guestcontrol ESC-CA01 copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    "${STAGING_WIN}\\Export-AdcsEvents.ps1" 'C:\lab\Export-AdcsEvents.ps1' >/dev/null 2>&1 && break
  sleep 3
done
STARTRUN=$(( $(date +%s) - MIN * 60 ))
STARTISO=$(ssh_kali "date -u -d @$STARTRUN +%Y-%m-%dT%H:%M:%SZ")
"$VBM" guestcontrol ESC-CA01 run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
  --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 240000 \
  -- -NoProfile -ExecutionPolicy Bypass -File 'C:\lab\Export-AdcsEvents.ps1' \
     -OutDir 'C:\lab\export\events' -StartTime $STARTISO 2>&1 | tr -d '\r' | tail -6
"$VBM" guestcontrol ESC-CA01 copyfrom --username "$ADMIN_USER" --password "$ADMIN_PASS" --recursive \
  'C:\lab\export\events' "${STAGING_WIN}\\events-ca01-$LABEL" >/dev/null 2>&1
cp -f "/opt/virtualbox VMs/adcs-lab/staging/events-ca01-$LABEL/"* "$DEST"/ 2>/dev/null || true
ls -l "$DEST" 2>/dev/null | tail -5
echo "CA_EVENTS_DONE $LABEL"
