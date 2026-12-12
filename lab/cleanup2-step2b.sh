#!/usr/bin/env bash
# cleanup2-step2b.sh - boot esc-full, apply the baseline fix on CA01, prove the
# audit events and PKINIT, then power off.
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh
LOG=/tmp/adcs-lab/cleanup2-2b.log
EVID=/opt/adcs-lab/evidence/02-config/cleanup2
mkdir -p "$EVID"
: > "$LOG"
log() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*" | tee -a "$LOG"; }
vm_state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }
wait_guest() {
    local vm="$1" d=$(( $(date +%s) + 1200 ))
    while [ "$(date +%s)" -lt "$d" ]; do
        "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\cmd.exe' \
            --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 20000 \
            -- /c echo GUEST_READY 2>/dev/null | tr -d '\r' | grep -q GUEST_READY && return 0
        sleep 15
    done
    return 1
}
gc() { local vm="$1"; shift; "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
    --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --wait-stderr --timeout "${1:-240000}" \
    -- -NoProfile -NonInteractive -ExecutionPolicy Bypass "${@:2}" 2>&1 | tr -d '\r'; }
push_to() { cp "$2" "$STAGING_LINUX/$(basename "$2")"; "$VBM" guestcontrol "$1" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    "${STAGING_WIN}\\$(basename "$2")" "C:\\lab\\$(basename "$2")" >/dev/null 2>&1 || log "$1: push failed $(basename "$2")"; }
pull_from() { "$VBM" guestcontrol "$1" copyfrom --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    "C:\\lab\\export\\$2" "${STAGING_WIN}\\$2" >/dev/null 2>&1 \
    && cp "$STAGING_LINUX/$2" "$EVID/$2" && log "pulled $2"; }
ASKPASS=/tmp/adcs-lab/askpass.sh
printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"
kali() { SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o ConnectTimeout=20 kali@10.0.1.154 \
    "export PATH=\$HOME/.local/bin:\$PATH; unset KRB5CCNAME; $1" 2>/dev/null; }

SDDL='D:(A;OICI;CCLCSWLOCR;;;AU)(A;OICI;CCLCSWRPWPDTLOCR;;;SY)(A;OICI;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;OICI;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SO)(A;;RPWP;;;BA)(A;;RPWP;;;DA)(A;;RPWP;;;S-1-5-21-1111111111-2222222222-3333333333-519)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)'

for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do
    [ "$(vm_state "$vm")" = poweroff ] || { log "$vm not poweroff"; exit 1; }
done
log "restore esc-full (DC01, CA01)"
"$VBM" snapshot "$DC01_NAME" restore esc-full 2>&1 | tr -d '\r' | tail -1 | tee -a "$LOG"
"$VBM" snapshot "$CA01_NAME" restore esc-full 2>&1 | tr -d '\r' | tail -1 | tee -a "$LOG"
for vm in "$DC01_NAME" "$CA01_NAME"; do "$VBM" discardstate "$vm" >/dev/null 2>&1 || true; done

log "start DC01"
"$VBM" startvm "$DC01_NAME" --type headless >/dev/null 2>&1
wait_guest "$DC01_NAME" || { log "DC01 timeout"; exit 1; }
sleep 60
log "start CA01"
"$VBM" startvm "$CA01_NAME" --type headless >/dev/null 2>&1
wait_guest "$CA01_NAME" || { log "CA01 timeout"; exit 1; }
sleep 30
"$VBM" startvm kali-linux-2025.2 --type headless >/dev/null 2>&1 || true
for i in $(seq 1 60); do kali 'echo KALI_READY' | grep -q KALI_READY && break; sleep 5; done
log "guests ready"

push_to "$CA01_NAME" ps/cleanup2-02-ca01-fix-baseline.ps1
push_to "$CA01_NAME" w3b12/ps/w3b12-02-ca01-crl.ps1
push_to "$CA01_NAME" w3b12/ps/w3b12-40-ca01-4886-4887.ps1
push_to "$DC01_NAME" w3b12/ps/w3b12-03-dc01-kdc-refresh.ps1

log "CA01: apply baseline fix"
gc "$CA01_NAME" 600000 -Command "& 'C:\lab\cleanup2-02-ca01-fix-baseline.ps1' -DefaultSddl '$SDDL'" | tail -40 | tee -a "$LOG"
pull_from "$CA01_NAME" cleanup2-fix-ca01.txt

log "CA01: secure channel verify"
gc "$CA01_NAME" 120000 -Command "nltest /sc_verify:lab.local; 'RC=' + \$LASTEXITCODE" | tail -6 | tee -a "$LOG"

log "CA01: machine account reset + reboot"
gc "$CA01_NAME" 180000 -Command "\$c = New-Object System.Management.Automation.PSCredential('LAB\\Administrator', (ConvertTo-SecureString 'P@ssw0rd' -AsPlainText -Force)); Reset-ComputerMachinePassword -Credential \$c -Server DC01.lab.local; 'RESET_RC=' + \$?" | tail -4 | tee -a "$LOG"
gc "$CA01_NAME" 60000 -Command "Restart-Computer -Force" >/dev/null 2>&1
sleep 20
for i in $(seq 1 60); do wait_guest "$CA01_NAME" && break; sleep 10; done
wait_guest "$CA01_NAME" || { log "CA01 did not return"; exit 1; }
log "CA01 back"

log "CA01 CRL republish"
gc "$CA01_NAME" 240000 -Command "& 'C:\lab\w3b12-02-ca01-crl.ps1'" | tail -12 | tee -a "$LOG"
log "DC01 cache purge + KDC restart"
gc "$DC01_NAME" 240000 -Command "& 'C:\lab\w3b12-03-dc01-kdc-refresh.ps1'" | tail -8 | tee -a "$LOG"

log "CA01: audit state after fix"
gc "$CA01_NAME" 120000 -Command "auditpol /get /subcategory:'Certification Services'; certutil -getreg CA\EditFlags; certutil -getreg CA\AuditFilter" | tail -15 | tee -a "$LOG"

log "CA01: event counts before the request"
gc "$CA01_NAME" 180000 -Command "& 'C:\lab\w3b12-40-ca01-4886-4887.ps1' -Tag before -Last 3" | tail -25 | tee -a "$LOG"

log "kali: wait 180s for the CA RPC endpoint, then enroll as alice"
sleep 180
kali "mkdir -p /tmp/2C/cleanup2 && cd /tmp/2C/cleanup2 && rm -f alice*"
for i in 1 2 3; do
    log "req attempt $i"
    kali "cd /tmp/2C/cleanup2 && timeout 150 certipy req -u alice@lab.local -p 'P@ssw0rd-alice' -ca LAB-CA01-CA -template User -dc-ip 10.0.0.10 -target 10.0.0.11 -ns 10.0.0.10 -ldap-scheme ldap -out alice > req.txt 2>&1; echo RC=\$? >> req.txt"
    kali "cd /tmp/2C/cleanup2 && grep -q 'Successfully requested certificate' req.txt" && break
    sleep 60
done
kali "cd /tmp/2C/cleanup2 && timeout 120 certipy auth -pfx alice.pfx -dc-ip 10.0.0.10 -ns 10.0.0.10 > auth.txt 2>&1; echo RC=\$? >> auth.txt"
kali "cd /tmp/2C/cleanup2 && tar czf - req.txt auth.txt" 2>/dev/null | tar xzf - -C "$EVID" 2>/dev/null
grep -aE 'Request ID|Got TGT|NT hash|KDC_ERR|error|Saved' "$EVID/req.txt" "$EVID/auth.txt" 2>/dev/null | head -12 | tee "$EVID/pkinit.txt"

log "CA01: 4886/4887 after the request"
gc "$CA01_NAME" 180000 -Command "& 'C:\lab\w3b12-40-ca01-4886-4887.ps1' -Tag after -Last 6" | tee "$EVID/4886-4887-after.txt" | tail -40

log "power off"
for vm in "$DC01_NAME" "$CA01_NAME"; do gc "$vm" 60000 -Command "Stop-Computer -Force" >/dev/null 2>&1 || true; done
for vm in "$DC01_NAME" "$CA01_NAME"; do d=$(( $(date +%s) + 240 )); while [ "$(date +%s)" -lt "$d" ] && [ "$(vm_state "$vm")" != poweroff ]; do sleep 5; done; [ "$(vm_state "$vm")" = poweroff ] || "$VBM" controlvm "$vm" poweroff >/dev/null 2>&1; done
"$VBM" controlvm kali-linux-2025.2 acpipowerbutton >/dev/null 2>&1 || true
log "state DC01=$(vm_state "$DC01_NAME") CA01=$(vm_state "$CA01_NAME")"
log "DONE"
