#!/usr/bin/env bash
# diag-ca01-rpc.sh - boot DC01+CA01 and inspect why the CA RPC endpoint stops
# answering after the machine-password reset and reboot.
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh
OUT=/tmp/adcs-lab/2ct/ca01-rpc-diag.txt
vm_state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }
wait_guest() { local vm="$1"; local d=$(( $(date +%s) + 900 )); while [ "$(date +%s)" -lt "$d" ]; do "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\cmd.exe' --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 20000 -- /c echo GUEST_READY 2>/dev/null | tr -d '\r' | grep -q GUEST_READY && return 0; sleep 10; done; return 1; }
"$VBM" startvm "$DC01_NAME" --type headless >/dev/null 2>&1
"$VBM" startvm "$CA01_NAME" --type headless >/dev/null 2>&1
wait_guest "$DC01_NAME" && wait_guest "$CA01_NAME" || { echo "guest timeout"; exit 1; }
sleep 90
{
echo "=== host reachability from WSL $(date '+%H:%M:%S') ==="
timeout 5 bash -c 'cat < /dev/null > /dev/tcp/10.0.0.11/135' && echo "tcp135 open" || echo "tcp135 CLOSED"
timeout 5 bash -c 'cat < /dev/null > /dev/tcp/10.0.0.11/445' && echo "tcp445 open" || echo "tcp445 CLOSED"
timeout 5 bash -c 'cat < /dev/null > /dev/tcp/10.0.0.11/80' && echo "tcp80 open" || echo "tcp80 CLOSED"
echo "=== CA01 ==="
"$VBM" guestcontrol "$CA01_NAME" run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --wait-stderr --timeout 180000 -- -NoProfile -Command "
Get-Service CertSvc,RpcSs,RpcEpm,Netlogon,Dnscache,W3SVC -ErrorAction SilentlyContinue | Format-Table Name,Status,StartType -AutoSize | Out-String
Get-NetConnectionProfile | Format-List Name,InterfaceAlias,NetworkCategory | Out-String
Get-NetFirewallProfile | Format-Table Name,Enabled,DefaultInboundAction -AutoSize | Out-String
Get-NetIPAddress -AddressFamily IPv4 | Where-Object {\$_.IPAddress -like '192.168.*'} | Format-Table IPAddress,InterfaceAlias -AutoSize | Out-String
netstat -ano | Select-String ':135\s' | Select-Object -First 3 | Out-String
certutil -ping 2>&1 | Out-String
(Get-EventLog -LogName System -Newest 400 -ErrorAction SilentlyContinue | Where-Object {\$_.Source -match 'CertSvc|Certification|NETLOGON'} | Select-Object -First 8 TimeGenerated,Source,EventID,EntryType | Format-Table -AutoSize | Out-String)
" 2>&1 | tr -d '\r'
} | tee "$OUT"
