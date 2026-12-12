#!/usr/bin/env bash
# 2C-retry-pkinit.sh <branch> - boot the current branch state, retry the alice
# enrollment after the CA RPC endpoint has come back (known one-minute gap
# after a CA reboot), then PKINIT.
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh
BR="${1:?branch}"
EVID="/opt/adcs-lab/evidence/02-config/2C/${BR}"
KALI='kali@10.0.1.154'; ASKPASS=/tmp/adcs-lab/askpass.sh
printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"
log() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }
vm_state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }
wait_guest() { local vm="$1"; local d=$(( $(date +%s) + 900 )); while [ "$(date +%s)" -lt "$d" ]; do "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\cmd.exe' --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 20000 -- /c echo GUEST_READY 2>/dev/null | tr -d '\r' | grep -q GUEST_READY && return 0; sleep 10; done; return 1; }
kali() { SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=20 "$KALI" "export PATH=\$HOME/.local/bin:\$PATH; unset KRB5CCNAME; $1" 2>/dev/null; }

for vm in "$DC01_NAME" "$CA01_NAME"; do "$VBM" startvm "$vm" --type headless >/dev/null 2>&1; done
"$VBM" startvm kali-linux-2025.2 --type headless >/dev/null 2>&1 || true
wait_guest "$DC01_NAME" && wait_guest "$CA01_NAME" || { log "guest timeout"; exit 1; }
for i in $(seq 1 40); do kali 'echo KALI_READY' | grep -q KALI_READY && break; sleep 5; done
log "guests ready, waiting 120s for the CA RPC endpoint"
sleep 120
kali "mkdir -p /tmp/2C/$BR && cd /tmp/2C/$BR && rm -f alice*"
for i in 1 2 3; do
    log "req attempt $i"
    kali "cd /tmp/2C/$BR && timeout 150 certipy req -u alice@lab.local -p 'P@ssw0rd-alice' -ca LAB-CA01-CA -template User -dc-ip 10.0.0.10 -target 10.0.0.11 -ns 10.0.0.10 -ldap-scheme ldap -out alice > req.txt 2>&1; echo RC=\$? >> req.txt"
    if kali "cd /tmp/2C/$BR && grep -q 'Saved certificate' req.txt"; then log "req ok"; break; fi
    sleep 60
done
kali "cd /tmp/2C/$BR && timeout 120 certipy auth -pfx alice.pfx -dc-ip 10.0.0.10 -ns 10.0.0.10 > auth.txt 2>&1; echo RC=\$? >> auth.txt"
kali "cd /tmp/2C/$BR && tar czf - req.txt auth.txt" 2>/dev/null | tar xzf - -C "$EVID" 2>/dev/null
grep -aE 'Got TGT|NT hash|KDC_ERR|error|Request ID|Saved|Saved certificate' "$EVID/req.txt" "$EVID/auth.txt" 2>/dev/null | head -10 | tee "$EVID/${BR}-pkinit-retry2.txt"
for vm in "$DC01_NAME" "$CA01_NAME"; do "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 60000 -- -NoProfile -Command "Stop-Computer -Force" >/dev/null 2>&1 || true; done
for vm in "$DC01_NAME" "$CA01_NAME"; do d=$(( $(date +%s) + 240 )); while [ "$(date +%s)" -lt "$d" ] && [ "$(vm_state "$vm")" != "poweroff" ]; do sleep 5; done; [ "$(vm_state "$vm")" = "poweroff" ] || "$VBM" controlvm "$vm" poweroff >/dev/null 2>&1; done
"$VBM" controlvm kali-linux-2025.2 acpipowerbutton >/dev/null 2>&1 || true
log "done: $(vm_state "$DC01_NAME")/$(vm_state "$CA01_NAME")"
