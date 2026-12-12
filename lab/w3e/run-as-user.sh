#!/usr/bin/env bash
# run-as-user.sh - run a local ps1 on a lab guest as LAB\alice, non-elevated.
#   ./run-as-user.sh ESC-CA01 ps/W3G-10-esc12-demo.ps1 "-CaCert C:\lab\x.cer"
# Uses ps/run-as-alice.ps1 (Start-Process -Credential) because scheduled tasks
# as LAB\alice never start on this build (no batch logon right).
set -uo pipefail
cd "$(dirname "$0")/.."
source ./00-lab-vars.sh
VM="${1:?vm}"; shift
PSFILE="${1:?ps1}"; shift
BASE="$(basename "$PSFILE")"
STUB="${BASE%.ps1}"
ARGS="$*"

cp "$PSFILE" "$STAGING_LINUX/$BASE"
cp ./ps/run-as-alice.ps1 "$STAGING_LINUX/run-as-alice.ps1"
for f in "$BASE" run-as-alice.ps1; do
    for try in 1 2 3; do
        if "$VBM" guestcontrol "$VM" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
             "${STAGING_WIN}\\${f}" "C:\\lab\\${f}" >/dev/null 2>&1; then break; fi
        sleep 3
    done
done

EXTRA=()
if [ -n "$ARGS" ]; then EXTRA=(-ScriptArgs "$ARGS"); fi
"$VBM" guestcontrol "$VM" run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
    --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --wait-stderr --timeout 600000 \
    -- -NoProfile -ExecutionPolicy Bypass -File 'C:\lab\run-as-alice.ps1' -Script "C:\\lab\\${BASE}" ${EXTRA[@]+"${EXTRA[@]}"} 2>&1 | tr -d '\r'
