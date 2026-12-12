#!/usr/bin/env bash
# diag-ca01-3932.sh - why does the CA RPC endpoint not answer on patched-3932
# after the machine-password reset and reboot?
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh
OUT=/tmp/adcs-lab/2ct/ca01-3932-diag.txt
vm_state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }
wait_guest() { local vm="$1"; local d=$(( $(date +%s) + 900 )); while [ "$(date +%s)" -lt "$d" ]; do "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\cmd.exe' --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 20000 -- /c echo GUEST_READY 2>/dev/null | tr -d '\r' | grep -q GUEST_READY && return 0; sleep 10; done; return 1; }
"$VBM" startvm "$DC01_NAME" --type headless >/dev/null 2>&1
wait_guest "$DC01_NAME" || exit 1
sleep 45
"$VBM" startvm "$CA01_NAME" --type headless >/dev/null 2>&1
wait_guest "$CA01_NAME" || exit 1
sleep 60
{
echo "=== CA01 services and CA state $(date '+%H:%M:%S') ==="
"$VBM" guestcontrol "$CA01_NAME" run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --wait-stderr --timeout 240000 -- -NoProfile -Command "
Get-Service CertSvc,W3SVC,Netlogon,RpcSs -ErrorAction SilentlyContinue | Format-Table Name,Status,StartType -AutoSize | Out-String
certutil -ping 2>&1 | Select-Object -First 6 | Out-String
netstat -ano | Select-String ':135\s' | Select-Object -First 2 | Out-String
Get-WinEvent -LogName Application -MaxEvents 400 -ErrorAction SilentlyContinue | Where-Object { \$_.ProviderName -match 'CertSvc|CertificateServices' } | Select-Object -First 6 TimeCreated,Id,LevelDisplayName,Message | Format-List | Out-String
Get-EventLog -LogName System -Newest 300 -ErrorAction SilentlyContinue | Where-Object { \$_.Source -match 'NETLOGON' } | Select-Object -First 4 TimeGenerated,EventID | Format-Table -AutoSize | Out-String
nltest /sc_query:lab.local 2>&1 | Out-String
" 2>&1 | tr -d '\r'
echo "=== certutil -CRL direct ==="
"$VBM" guestcontrol "$CA01_NAME" run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --wait-stderr --timeout 240000 -- -NoProfile -Command "certutil -CRL 2>&1 | Out-String; Get-ChildItem C:\Windows\System32\CertSrv\CertEnroll\*.crl | Select-Object Name,LastWriteTime,Length | Format-Table -AutoSize | Out-String" 2>&1 | tr -d '\r' | tail -25
} | tee "$OUT"
