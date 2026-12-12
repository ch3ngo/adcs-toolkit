#!/usr/bin/env bash
# 2C-fix-pkinit.sh - repair CA01's machine account after a branch restore
# (R1 lesson: Test-ComputerSecureChannel can read True while CertSvc still gets
# 1311 from AD), republish the CRL, purge the DC cache, restart the KDC and
# retry PKINIT as alice.
#
# Usage: ./2C-fix-pkinit.sh <branch>
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh
BR="${1:?branch}"
EVID="/opt/adcs-lab/evidence/02-config/2C/${BR}"
KALI='kali@10.0.1.154'
ASKPASS=/tmp/adcs-lab/askpass.sh
mkdir -p "$EVID"
printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"
log() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }
vm_state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }
gc_host() { local vm="$1"; shift; "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --wait-stderr --timeout "${1:-240000}" -- -NoProfile -NonInteractive -ExecutionPolicy Bypass "${@:2}" 2>&1 | tr -d '\r'; }
wait_guest() { local vm="$1"; local d=$(( $(date +%s) + 900 )); while [ "$(date +%s)" -lt "$d" ]; do "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\cmd.exe' --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 20000 -- /c echo GUEST_READY 2>/dev/null | tr -d '\r' | grep -q GUEST_READY && return 0; sleep 10; done; return 1; }
kali() { SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=20 "$KALI" "export PATH=\$HOME/.local/bin:\$PATH; unset KRB5CCNAME; $1" 2>/dev/null; }
push_to() { cp "$2" "${LAB_BASE}/staging/$(basename "$2")"; "$VBM" guestcontrol "$1" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" "${LAB_BASE_WIN}\\staging\\$(basename "$2")" "C:\\lab\\$(basename "$2")" >/dev/null 2>&1; }

for vm in "$DC01_NAME" "$CA01_NAME"; do
    [ "$(vm_state "$vm")" = "poweroff" ] || { log "$vm not poweroff"; exit 1; }
done
# boot one at a time: concurrent boots have wedged the guest agents under NEM
"$VBM" startvm "$DC01_NAME" --type headless >/dev/null 2>&1
wait_guest "$DC01_NAME" || { log "DC01 timeout"; exit 1; }
log "DC01 ready"
sleep 60
"$VBM" startvm "$CA01_NAME" --type headless >/dev/null 2>&1
wait_guest "$CA01_NAME" || { log "CA01 timeout"; exit 1; }
log "CA01 ready"
sleep 30
"$VBM" startvm kali-linux-2025.2 --type headless >/dev/null 2>&1 || true
for i in $(seq 1 40); do kali 'echo KALI_READY' | grep -q KALI_READY && break; sleep 5; done
log "guests ready"

log "CA01: machine account before"
gc_host "$CA01_NAME" 120000 -Command "nltest /sc_verify:lab.local; (Get-EventLog -LogName System -Source NETLOGON -Newest 5 -ErrorAction SilentlyContinue | Select-Object TimeGenerated,EventID,Message | Format-List | Out-String)" | tail -20 | tee "$EVID/${BR}-machine-before.txt"

log "CA01: Reset-ComputerMachinePassword"
gc_host "$CA01_NAME" 120000 -Command "\$c = New-Object System.Management.Automation.PSCredential('LAB\\Administrator', (ConvertTo-SecureString 'P@ssw0rd' -AsPlainText -Force)); Reset-ComputerMachinePassword -Credential \$c -Server DC01.lab.local; 'RESET_RC=' + \$?" | tail -6 | tee -a "$EVID/${BR}-machine-before.txt"

log "CA01: reboot"
gc_host "$CA01_NAME" 60000 -Command "Restart-Computer -Force" >/dev/null 2>&1
sleep 20
for i in $(seq 1 60); do [ "$(vm_state "$CA01_NAME")" = "running" ] && wait_guest "$CA01_NAME" && break; sleep 10; done
wait_guest "$CA01_NAME" || { log "CA01 did not come back"; exit 1; }
log "CA01 back"

push_to "$CA01_NAME" w3b12/ps/w3b12-02-ca01-crl.ps1
push_to "$DC01_NAME" w3b12/ps/w3b12-03-dc01-kdc-refresh.ps1
log "CA01: CRL republish"
gc_host "$CA01_NAME" 180000 -Command "& 'C:\lab\w3b12-02-ca01-crl.ps1'" | tail -8 | tee "$EVID/${BR}-crl2.txt"
log "DC01: cache purge + KDC restart"
gc_host "$DC01_NAME" 180000 -Command "& 'C:\lab\w3b12-03-dc01-kdc-refresh.ps1'" | tail -8 | tee "$EVID/${BR}-kdc-refresh2.txt"

log "kali: PKINIT retry (waiting 180s for the CA RPC endpoint)"
sleep 180
kali "mkdir -p /tmp/2C/$BR && cd /tmp/2C/$BR && rm -f alice*"
for i in 1 2 3; do
    log "req attempt $i"
    kali "cd /tmp/2C/$BR && timeout 150 certipy req -u alice@lab.local -p 'P@ssw0rd-alice' -ca LAB-CA01-CA -template User -dc-ip 10.0.0.10 -target 10.0.0.11 -ns 10.0.0.10 -ldap-scheme ldap -out alice > req.txt 2>&1; echo RC=\$? >> req.txt"
    kali "cd /tmp/2C/$BR && grep -q 'Successfully requested certificate' req.txt" && break
    sleep 90
done
kali "cd /tmp/2C/$BR && timeout 120 certipy auth -pfx alice.pfx -dc-ip 10.0.0.10 -ns 10.0.0.10 > auth.txt 2>&1; echo RC=\$? >> auth.txt"
kali "cd /tmp/2C/$BR && tar czf - req.txt auth.txt alice.pfx alice.crt 2>/dev/null" 2>/dev/null | tar xzf - -C "$EVID" 2>/dev/null
grep -aE 'Got TGT|NT hash|KDC_ERR|error|Request ID|Saved' "$EVID/req.txt" "$EVID/auth.txt" 2>/dev/null | head -10 | tee "$EVID/${BR}-pkinit-retry.txt"

log "power off"
for vm in "$DC01_NAME" "$CA01_NAME"; do gc_host "$vm" 60000 -Command "Stop-Computer -Force" >/dev/null 2>&1 || true; done
for vm in "$DC01_NAME" "$CA01_NAME"; do d=$(( $(date +%s) + 240 )); while [ "$(date +%s)" -lt "$d" ] && [ "$(vm_state "$vm")" != "poweroff" ]; do sleep 5; done; [ "$(vm_state "$vm")" = "poweroff" ] || "$VBM" controlvm "$vm" poweroff >/dev/null 2>&1; done
"$VBM" controlvm kali-linux-2025.2 acpipowerbutton >/dev/null 2>&1 || true
log "done: $(vm_state "$DC01_NAME")/$(vm_state "$CA01_NAME")"
