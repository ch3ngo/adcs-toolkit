#!/usr/bin/env bash
# gcasync.sh - start a local ps1 on a lab guest as a scheduled task and return at
# once. The script runs under ps/run-wrapped.ps1, which transcripts everything to
# C:\lab\logs\<base>.log and appends WRAPPER_DONE. Use gcwait.sh to collect it.
# Arguments are passed through a side file (C:\lab\<base>.args) because the
# schtasks /tr field is limited to 261 characters and mangles quoting.
#   ./gcasync.sh ESC-DC01 ps/W3E-02-dc01-store-dump.ps1 "-Label cell1 -Thumb ABCD"
set -uo pipefail
cd "$(dirname "$0")/.."
source ./00-lab-vars.sh
VM="${1:?vm}"; shift
PSFILE="${1:?ps1}"; shift
BASE="$(basename "$PSFILE")"
STUB="${BASE%.ps1}"
TASK="w3e_$(echo "$STUB" | tr -c 'A-Za-z0-9' '_')_$(date +%H%M%S)_$RANDOM"
mkdir -p "$STAGING_LINUX"
cp "$PSFILE" "$STAGING_LINUX/$BASE"
cp ./ps/run-wrapped.ps1 "$STAGING_LINUX/run-wrapped.ps1"
printf '%s' "$*" > "$STAGING_LINUX/$BASE.args"
FILES=("$BASE" run-wrapped.ps1 "$BASE.args")
for f in "${FILES[@]}"; do
    for try in 1 2 3; do
        if "$VBM" guestcontrol "$VM" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
             "${STAGING_WIN}\\${f}" "C:\\lab\\${f}" >/dev/null 2>&1; then break; fi
        sleep 3
    done
done
TR="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\run-wrapped.ps1 -Script C:\\lab\\${BASE}"
# remove the previous transcript first so a waiting gcwait cannot read stale output
"$VBM" guestcontrol "$VM" run --exe 'C:\Windows\System32\cmd.exe' \
    --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 60000 \
    -- /c "del /q C:\\lab\\logs\\${STUB}.log 2>nul & echo CLEARED" 2>&1 | tr -d '\r' | tail -1
"$VBM" guestcontrol "$VM" run --exe 'C:\Windows\System32\schtasks.exe' \
    --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 120000 \
    -- /create /tn "$TASK" /tr "$TR" /sc once /st 00:00 /ru Administrator /rp "$ADMIN_PASS" /f 2>&1 | tr -d '\r' | grep -E 'SUCCESS|ERROR' | tail -2
"$VBM" guestcontrol "$VM" run --exe 'C:\Windows\System32\schtasks.exe' \
    --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 120000 \
    -- /run /tn "$TASK" 2>&1 | tr -d '\r' | grep -E 'SUCCESS|ERROR' | tail -2
echo "STARTED task=$TASK vm=$VM log=C:\\lab\\logs\\${STUB}.log args=[$*]"
