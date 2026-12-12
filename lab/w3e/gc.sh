#!/usr/bin/env bash
# gc.sh - run a local ps1 on a lab guest as the local Administrator.
#   ./gc.sh ESC-DC01 ps/W3E-02-dc01-store-dump.ps1 -Label cell1
# Copies the file to C:\lab and runs it with -File plus the given arguments.
# No -Mac is passed (unlike build.sh run), so plain scripts work.
set -uo pipefail
cd "$(dirname "$0")/.."          # lab/
source ./00-lab-vars.sh
VM="${1:?vm}"; shift
PSFILE="${1:?ps1}"; shift
BASE="$(basename "$PSFILE")"
mkdir -p "$STAGING_LINUX"
cp "$PSFILE" "$STAGING_LINUX/$BASE"
"$VBM" guestcontrol "$VM" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    "${STAGING_WIN}\\${BASE}" "C:\\lab\\${BASE}" 2>&1 | tr -d '\r' | grep -v '^$' | tail -2
ARGS=()
for a in "$@"; do ARGS+=("$a"); done
"$VBM" guestcontrol "$VM" run \
    --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
    --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    --wait-stdout --wait-stderr --timeout 300000 \
    -- -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\\lab\\${BASE}" "${ARGS[@]}" 2>&1 | tr -d '\r'
