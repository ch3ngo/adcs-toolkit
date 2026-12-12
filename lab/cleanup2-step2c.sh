#!/usr/bin/env bash
# cleanup2-step2c.sh - patience run: boot esc-full, wait out the CA RPC warm-up,
# obtain one enrollment as alice, capture 4886/4887 and prove PKINIT.
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh
LOG=/tmp/adcs-lab/cleanup2-2c.log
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
    "${STAGING_WIN}\\$(basename "$2")" "C:\\lab\\$(basename "$2")" >/dev/null 2>&1; }
ASKPASS=/tmp/adcs-lab/askpass.sh
printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"
kali() { SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o ConnectTimeout=20 kali@10.0.1.154 \
    "export PATH=\$HOME/.local/bin:\$PATH; unset KRB5CCNAME; $1" 2>/dev/null; }

for vm in "$DC01_NAME" "$CA01_NAME"; do [ "$(vm_state "$vm")" = poweroff ] || { log "$vm not poweroff"; exit 1; }; done
log "restore esc-full pair"
"$VBM" snapshot "$DC01_NAME" restore esc-full 2>&1 | tr -d '\r' | tail -1 | tee -a "$LOG"
"$VBM" snapshot "$CA01_NAME" restore esc-full 2>&1 | tr -d '\r' | tail -1 | tee -a "$LOG"
for vm in "$DC01_NAME" "$CA01_NAME"; do "$VBM" discardstate "$vm" >/dev/null 2>&1 || true; done
log "boot DC01"
"$VBM" startvm "$DC01_NAME" --type headless >/dev/null 2>&1
wait_guest "$DC01_NAME" || { log "DC01 timeout"; exit 1; }
sleep 60
log "boot CA01"
"$VBM" startvm "$CA01_NAME" --type headless >/dev/null 2>&1
wait_guest "$CA01_NAME" || { log "CA01 timeout"; exit 1; }
sleep 60
"$VBM" startvm kali-linux-2025.2 --type headless >/dev/null 2>&1 || true
for i in $(seq 1 60); do kali 'echo KALI_READY' | grep -q KALI_READY && break; sleep 5; done
log "guests ready"

push_to "$CA01_NAME" w3b12/ps/w3b12-02-ca01-crl.ps1
push_to "$CA01_NAME" w3b12/ps/w3b12-40-ca01-4886-4887.ps1
push_to "$DC01_NAME" w3b12/ps/w3b12-03-dc01-kdc-refresh.ps1

log "CA01 health + CRL"
gc "$CA01_NAME" 240000 -Command "Get-Service CertSvc,W3SVC | Select-Object Name,Status | Format-Table -AutoSize; certutil -ping; & 'C:\lab\w3b12-02-ca01-crl.ps1'" | tail -20 | tee -a "$LOG"
log "DC01 CRL purge + KDC restart"
gc "$DC01_NAME" 240000 -Command "& 'C:\lab\w3b12-03-dc01-kdc-refresh.ps1'" | tail -6 | tee -a "$LOG"

kali "mkdir -p /tmp/2C/cleanup2c && cd /tmp/2C/cleanup2c && rm -f alice* req.txt auth.txt"
OK=0
for i in $(seq 1 18); do
    log "req attempt $i"
    kali "cd /tmp/2C/cleanup2c && timeout 110 certipy req -u alice@lab.local -p 'P@ssw0rd-alice' -ca LAB-CA01-CA -template User -dc-ip 10.0.0.10 -target 10.0.0.11 -ns 10.0.0.10 -ldap-scheme ldap -out alice > req-$i.txt 2>&1; echo RC=\$? >> req-$i.txt"
    kali "cd /tmp/2C/cleanup2c && grep -q 'Successfully requested certificate' req-$i.txt" && { OK=1; log "issuance on attempt $i"; break; }
    sleep 120
done
log "issuance OK=$OK"
kali "cd /tmp/2C/cleanup2c && timeout 120 certipy auth -pfx alice.pfx -dc-ip 10.0.0.10 -ns 10.0.0.10 > auth.txt 2>&1; echo RC=\$? >> auth.txt"
kali "cd /tmp/2C/cleanup2c && for f in req-*.txt; do [ \"\$f\" = req-1.txt ] && continue; done; tar czf - req-*.txt auth.txt ${OK:+alice.pfx} 2>/dev/null" 2>/dev/null | tar xzf - -C "$EVID" 2>/dev/null
grep -ahE 'Successfully requested|Request ID|Got TGT|NT hash|KDC_ERR|error|Saved' "$EVID"/req-*.txt "$EVID/auth.txt" 2>/dev/null | tail -12 | tee "$EVID/pkinit2.txt"

log "CA01: 4886/4887 after"
gc "$CA01_NAME" 180000 -Command "& 'C:\lab\w3b12-40-ca01-4886-4887.ps1' -Tag after2 -Last 8" | tee "$EVID/4886-4887-after2.txt" | tail -30

log "power off"
for vm in "$DC01_NAME" "$CA01_NAME"; do gc "$vm" 60000 -Command "Stop-Computer -Force" >/dev/null 2>&1 || true; done
for vm in "$DC01_NAME" "$CA01_NAME"; do d=$(( $(date +%s) + 240 )); while [ "$(date +%s)" -lt "$d" ] && [ "$(vm_state "$vm")" != poweroff ]; do sleep 5; done; [ "$(vm_state "$vm")" = poweroff ] || "$VBM" controlvm "$vm" poweroff >/dev/null 2>&1; done
"$VBM" controlvm kali-linux-2025.2 acpipowerbutton >/dev/null 2>&1 || true
log "state DC01=$(vm_state "$DC01_NAME") CA01=$(vm_state "$CA01_NAME")"
log "DONE"
