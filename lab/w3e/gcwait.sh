#!/usr/bin/env bash
# gcwait.sh - wait for a gcasync.sh job and print its transcript.
#   ./gcwait.sh ESC-DC01 W3E-01-dc01-baseline.ps1 [timeout_s] [marker]
# ONE guest session: the wait loop runs inside the guest (PowerShell), so a slow
# job does not leak a VBoxManage guest session per poll ("Maximum number of
# concurrent guest sessions (32) reached" was the block-5 failure mode).
set -uo pipefail
cd "$(dirname "$0")/.."
source ./00-lab-vars.sh
VM="${1:?vm}"; BASE="${2:?ps1-base}"; LIMIT="${3:-600}"; MARKER="${4:-WRAPPER_DONE}"
STUB="${BASE%.ps1}"
LOG="C:\\lab\\logs\\${STUB}.log"
PS="/powershell.exe"   # relative to %SystemRoot%
CMD="\$d=(Get-Date).AddSeconds(${LIMIT}); while((Get-Date) -lt \$d){ if(Test-Path '${LOG}'){ if(Select-String -Path '${LOG}' -Pattern '${MARKER}' -Quiet){ Get-Content '${LOG}'; exit 0 } } Start-Sleep -Seconds 8 }; if(Test-Path '${LOG}'){ Get-Content '${LOG}' }; Write-Host 'GCWAIT_TIMEOUT'; exit 1"
"$VBM" guestcontrol "$VM" run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
    --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout $(( (LIMIT + 120) * 1000 )) \
    -- -NoProfile -ExecutionPolicy Bypass -Command "$CMD" 2>&1 | tr -d '\r'
