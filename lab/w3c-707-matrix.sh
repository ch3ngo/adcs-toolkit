#!/usr/bin/env bash
# w3c-707-matrix.sh - ESC6 certificate mapping matrix on the patched-0707-dconly DC.
# For each SCBE value: set it, reboot DC01 (the KDC reads SCBE at boot on this
# build; Restart-Service Kdc is not enough), re-sync the guest clock, then
# authenticate the four test certificates.
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh

CERTDIR=/home/labuser/w3c/esc6
run_guest() { # vm script-cmd
    "$VBM" guestcontrol "$1" run \
        --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
        --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        --wait-stdout --timeout 240000 -- -NoProfile -Command "$2" 2>&1 | tr -d '\r'
}
wait_guest() {
    local vm="$1" deadline=$(( $(date +%s) + 900 ))
    sleep 45
    while [ "$(date +%s)" -lt "$deadline" ]; do
        if "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\cmd.exe' \
             --username "$ADMIN_USER" --password "$ADMIN_PASS" \
             --wait-stdout --timeout 20000 -- /c echo GUEST_READY 2>/dev/null \
             | tr -d '\r' | grep -q GUEST_READY; then return 0; fi
        sleep 15
    done
    return 1
}
synctime() {
    local t; t=$(./kali-run.sh 'date -u "+%Y-%m-%d %H:%M:%S"')
    run_guest "$DC01_NAME" "Set-Date -Date ([datetime]::ParseExact('$t','yyyy-MM-dd HH:mm:ss',\$null)).AddSeconds(2); 'clock=' + (Get-Date).ToUniversalTime().ToString('HH:mm:ss')" | grep clock
}
auth() { # cert
    ./kali-run.sh "cd $CERTDIR && rm -f administrator.ccache && certipy auth -pfx $1.pfx -dc-ip $DC01_IP -ns $DC01_IP 2>&1 | grep -E 'Got TGT|Got hash|SID mismatch|KDC_ERR|error' | head -2 | tr '\n' ' '"
}

for v in "$@"; do
    echo "##### 707 SCBE=$v"
    run_guest "$DC01_NAME" "& 'C:\lab\2C-22-set-scbe.ps1' -Value $v -Tag w3c-707c-$v" | grep -E '^after='
    run_guest "$DC01_NAME" 'Restart-Computer -Force' >/dev/null 2>&1
    wait_guest "$DC01_NAME" || { echo "guest did not come back"; exit 1; }
    sleep 20
    synctime
    for c in esc6-user-admin esc6-user-admin-sid forge-sid-admin forge-sid-alice; do
        printf '%-22s ' "$c"
        auth "$c"
        echo
    done
done
