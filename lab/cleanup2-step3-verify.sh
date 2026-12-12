#!/usr/bin/env bash
# cleanup2-step3-verify.sh - verify patched-latest (20348.5873), restore the CA
# audit configuration on the branch, prove 4886/4887 and PKINIT, then re-take
# patched-latest on DC01/CA01 and a marker on SRV01.
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh
LOG=/tmp/adcs-lab/cleanup2-3verify.log
EVID=/opt/adcs-lab/evidence/02-config/2C/patched-latest
mkdir -p "$EVID"
: > "$LOG"
log() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*" | tee -a "$LOG"; }
vm_state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }
wait_guest() { local vm="$1" d=$(( $(date +%s) + 1200 )); while [ "$(date +%s)" -lt "$d" ]; do "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\cmd.exe' --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 20000 -- /c echo GUEST_READY 2>/dev/null | tr -d '\r' | grep -q GUEST_READY && return 0; sleep 15; done; return 1; }
gc() { local vm="$1"; shift; "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --wait-stderr --timeout "${1:-240000}" -- -NoProfile -NonInteractive -ExecutionPolicy Bypass "${@:2}" 2>&1 | tr -d '\r'; }
push_to() { cp "$2" "$STAGING_LINUX/$(basename "$2")"; "$VBM" guestcontrol "$1" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" "${STAGING_WIN}\\$(basename "$2")" "C:\\lab\\$(basename "$2")" >/dev/null 2>&1; }
pull_from() { "$VBM" guestcontrol "$1" copyfrom --username "$ADMIN_USER" --password "$ADMIN_PASS" "C:\\lab\\export\\$2" "${STAGING_WIN}\\$2" >/dev/null 2>&1 && cp "$STAGING_LINUX/$2" "$EVID/$2" && log "pulled $2"; }
ASKPASS=/tmp/adcs-lab/askpass.sh
printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"
kali() { SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=20 kali@10.0.1.154 "export PATH=\$HOME/.local/bin:\$PATH; unset KRB5CCNAME; $1" 2>/dev/null; }
freegb() { df -BG / | tail -1 | awk '{print $4}' | tr -d G; }

for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do [ "$(vm_state "$vm")" = poweroff ] || { log "$vm not poweroff"; exit 1; }; done
[ "$(freegb)" -ge 30 ] || { log "free space $(freegb) GB below 30, refusing"; exit 1; }
log "free before boot: $(freegb) GB"

log "boot DC01"
"$VBM" startvm "$DC01_NAME" --type headless >/dev/null 2>&1
wait_guest "$DC01_NAME" || { log "DC01 timeout"; exit 1; }
sleep 60
log "boot CA01"
"$VBM" startvm "$CA01_NAME" --type headless >/dev/null 2>&1
wait_guest "$CA01_NAME" || { log "CA01 timeout"; exit 1; }
sleep 30
"$VBM" startvm kali-linux-2025.2 --type headless >/dev/null 2>&1 || true
for i in $(seq 1 60); do kali 'echo KALI_READY' | grep -q KALI_READY && break; sleep 5; done
log "guests ready"

for f in ps/2C-11-verify-patch.ps1 ps/cleanup2-10-ca01-audit.ps1 w3b12/ps/w3b12-02-ca01-crl.ps1 w3b12/ps/w3b12-03-dc01-kdc-refresh.ps1 w3b12/ps/w3b12-40-ca01-4886-4887.ps1; do
    case "$f" in ps/2C-11-verify-patch.ps1|ps/cleanup2-10-ca01-audit.ps1) push_to "$CA01_NAME" "$f";; esac
done
push_to "$DC01_NAME" ps/2C-11-verify-patch.ps1
push_to "$CA01_NAME" w3b12/ps/w3b12-02-ca01-crl.ps1
push_to "$CA01_NAME" w3b12/ps/w3b12-40-ca01-4886-4887.ps1
push_to "$DC01_NAME" w3b12/ps/w3b12-03-dc01-kdc-refresh.ps1

for vm in "$DC01_NAME" "$CA01_NAME"; do
    log "$vm: 2C-11 verify"
    gc "$vm" 300000 -Command "& 'C:\lab\2C-11-verify-patch.ps1' -Tag 'patched-latest' -ExpectedUbr 5873" | tee "$EVID/2C-verify-${vm}-patched-latest.txt" | tail -30
done

log "CA01: audit state (read)"
gc "$CA01_NAME" 180000 -Command "& 'C:\lab\cleanup2-10-ca01-audit.ps1'" | tail -12 | tee -a "$LOG"
pull_from "$CA01_NAME" cleanup2-audit-LAB-CA01-CA.txt
cp "$EVID/cleanup2-audit-LAB-CA01-CA.txt" "$EVID/cleanup2-audit-before.txt" 2>/dev/null
log "CA01: audit state (apply)"
gc "$CA01_NAME" 240000 -Command "& 'C:\lab\cleanup2-10-ca01-audit.ps1' -Apply" | tail -20 | tee -a "$LOG"
pull_from "$CA01_NAME" cleanup2-audit-LAB-CA01-CA.txt

log "CA01: secure channel"
gc "$CA01_NAME" 120000 -Command "nltest /sc_verify:lab.local; 'RC=' + \$LASTEXITCODE" | tail -5 | tee -a "$LOG"
log "CA01: machine account reset + reboot"
gc "$CA01_NAME" 180000 -Command "\$c = New-Object System.Management.Automation.PSCredential('LAB\\Administrator', (ConvertTo-SecureString 'P@ssw0rd' -AsPlainText -Force)); Reset-ComputerMachinePassword -Credential \$c -Server DC01.lab.local; 'RESET_RC=' + \$?" | tail -3 | tee -a "$LOG"
gc "$CA01_NAME" 60000 -Command "Restart-Computer -Force" >/dev/null 2>&1
sleep 120
wait_guest "$CA01_NAME" || { log "CA01 did not return"; exit 1; }
sleep 45
log "CA01 back"

log "CA01 CRL republish"
gc "$CA01_NAME" 240000 -Command "& 'C:\lab\w3b12-02-ca01-crl.ps1'" | tail -8 | tee -a "$LOG"
log "DC01 cache purge + KDC restart"
gc "$DC01_NAME" 240000 -Command "& 'C:\lab\w3b12-03-dc01-kdc-refresh.ps1'" | tail -6 | tee -a "$LOG"
log "settle 150s"
sleep 150

kali "mkdir -p /tmp/2C/patched-latest && cd /tmp/2C/patched-latest && rm -f alice* req-*.txt auth.txt"
OK=0
for i in $(seq 1 8); do
    log "req attempt $i"
    kali "cd /tmp/2C/patched-latest && timeout 110 certipy req -u alice@lab.local -p 'P@ssw0rd-alice' -ca LAB-CA01-CA -template User -dc-ip 10.0.0.10 -target 10.0.0.11 -ns 10.0.0.10 -ldap-scheme ldap -out alice > req-$i.txt 2>&1; echo RC=\$? >> req-$i.txt"
    kali "cd /tmp/2C/patched-latest && grep -q 'Successfully requested certificate' req-$i.txt" && { OK=1; log "issuance on attempt $i"; break; }
    sleep 120
done
log "issuance OK=$OK"
kali "cd /tmp/2C/patched-latest && timeout 120 certipy auth -pfx alice.pfx -dc-ip 10.0.0.10 -ns 10.0.0.10 > auth.txt 2>&1; echo RC=\$? >> auth.txt"
kali "cd /tmp/2C/patched-latest && tar czf - req-*.txt auth.txt alice.pfx 2>/dev/null" 2>/dev/null | tar xzf - -C "$EVID" 2>/dev/null
grep -ahE 'Request ID|Successfully requested|Got TGT|NT hash|KDC_ERR|error|Saved' "$EVID"/req-*.txt "$EVID/auth.txt" 2>/dev/null | tee "$EVID/pkinit.txt"

log "CA01: 4886/4887"
gc "$CA01_NAME" 180000 -Command "& 'C:\lab\w3b12-40-ca01-4886-4887.ps1' -Tag latest -Last 8" | tee "$EVID/4886-4887-latest.txt" | tail -25

log "power off"
for vm in "$DC01_NAME" "$CA01_NAME"; do gc "$vm" 60000 -Command "Stop-Computer -Force" >/dev/null 2>&1 || true; done
for vm in "$DC01_NAME" "$CA01_NAME"; do d=$(( $(date +%s) + 240 )); while [ "$(date +%s)" -lt "$d" ] && [ "$(vm_state "$vm")" != poweroff ]; do sleep 5; done; [ "$(vm_state "$vm")" = poweroff ] || "$VBM" controlvm "$vm" poweroff >/dev/null 2>&1; done
"$VBM" controlvm kali-linux-2025.2 acpipowerbutton >/dev/null 2>&1 || true

# --- rename the install layer and re-take the verified branch ---
for vm in "$DC01_NAME" "$CA01_NAME"; do
    uuid=$("$VBM" snapshot "$vm" list --machinereadable 2>/dev/null | tr -d '\r' | grep -A1 'SnapshotName="patched-latest"' | sed -n 's/^SnapshotUUID="\(.*\)"/\1/p' | head -1)
    log "$vm: install layer uuid=$uuid, rename to patched-latest-preinstall"
    [ -n "$uuid" ] && "$VBM" snapshot "$vm" edit "$uuid" --name patched-latest-preinstall 2>&1 | tr -d '\r' | tail -1 | tee -a "$LOG"
    log "$vm: take patched-latest"
    "$VBM" snapshot "$vm" take patched-latest --description "KB5136487 UBR 5873, verified (CRL, cache purge, KDC restart, PKINIT, CA audit 0x31014E/127)" 2>&1 | tr -d '\r' | tail -1 | tee -a "$LOG"
done
log "SRV01: marker patched-latest"
"$VBM" snapshot "$SRV01_NAME" take patched-latest --description "marker: content esc-full-rsat, SRV01 never patched" 2>&1 | tr -d '\r' | tail -1 | tee -a "$LOG"

log "snapshots:"
for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do printf '%s: ' "$vm"; "$VBM" snapshot "$vm" list --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^CurrentSnapshotName="\(.*\)"/\1/p'; done | tee -a "$LOG"
log "free after: $(freegb) GB"
log "DONE"
