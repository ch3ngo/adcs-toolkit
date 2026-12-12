#!/usr/bin/env bash
# 2C-verify-branch.sh - boot one patched branch on DC01 and CA01 (SRV01 on
# esc-full-rsat, Kali for the client side), verify the patch state and health,
# repair the secure channel, republish the CRL, purge the DC CRL cache and
# restart the KDC, then prove PKINIT as alice. Powers everything off at the end.
#
# Usage: ./2C-verify-branch.sh <branch>
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh

BR="${1:?branch}"
EVID="/opt/adcs-lab/evidence/02-config/2C/${BR}"
KALI='kali@10.0.1.154'
ASKPASS=/tmp/adcs-lab/askpass.sh
RUN=/tmp/adcs-lab/2ct
mkdir -p "$EVID" "$RUN"
printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"
log() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }

VMS=("$DC01_NAME" "$CA01_NAME" "$SRV01_NAME")
vm_state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }
gc_host() {
    local vm="$1"; shift
    "$VBM" guestcontrol "$vm" run \
        --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
        --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        --wait-stdout --wait-stderr --timeout "${1:-180000}" \
        -- -NoProfile -NonInteractive -ExecutionPolicy Bypass "${@:2}" 2>&1 | tr -d '\r'
}
wait_guest() {
    local vm="$1"; local deadline=$(( $(date +%s) + 1200 ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        if "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\cmd.exe' \
             --username "$ADMIN_USER" --password "$ADMIN_PASS" \
             --wait-stdout --timeout 20000 -- /c echo GUEST_READY 2>/dev/null \
             | tr -d '\r' | grep -q GUEST_READY; then return 0; fi
        sleep 15
    done
    return 1
}
kali() {
    SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=20 "$KALI" \
        "export PATH=\$HOME/.local/bin:\$PATH; unset KRB5CCNAME; $1" 2>/dev/null
}

log "boot branch $BR"
for vm in "${VMS[@]}"; do
    [ "$(vm_state "$vm")" = "poweroff" ] || { log "$vm: not poweroff ($(vm_state "$vm"))"; exit 1; }
    "$VBM" startvm "$vm" --type headless >/dev/null 2>&1 || log "$vm: start returned nonzero"
done
"$VBM" startvm kali-linux-2025.2 --type headless >/dev/null 2>&1 || true
for vm in "${VMS[@]}"; do wait_guest "$vm" || { log "$vm: guest timeout"; exit 1; }; log "$vm: ready"; done
for i in $(seq 1 40); do kali 'echo KALI_READY' | grep -q KALI_READY && break; sleep 5; done
log "kali: $(kali 'echo KALI_READY')"

push_to() { # push_to <vm> <ps-file>
    cp "ps/$2" "${LAB_BASE}/staging/$2"
    "$VBM" guestcontrol "$1" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        "${LAB_BASE_WIN}\\staging\\$2" "C:\\lab\\$2" >/dev/null 2>&1 || log "$1: push failed $2"
}
push_to "$DC01_NAME" 2C-11-verify-patch.ps1
push_to "$CA01_NAME" 2C-11-verify-patch.ps1
push_to "$CA01_NAME" w3b12-02-ca01-crl.ps1
push_to "$CA01_NAME" 94-repair-securechannel.ps1
push_to "$SRV01_NAME" 94-repair-securechannel.ps1
push_to "$DC01_NAME" w3b12-03-dc01-kdc-refresh.ps1

# --- patch state and health ---
for vm in "$DC01_NAME" "$CA01_NAME"; do
    log "$vm: 2C-11 verify"
    gc_host "$vm" 300000 -Command "& 'C:\lab\2C-11-verify-patch.ps1' -Tag '$BR' -ExpectedUbr 0" | tee "$RUN/${vm}-${BR}-verify.txt" | tail -40
    cp "$RUN/${vm}-${BR}-verify.txt" "$EVID/" 2>/dev/null || true
done

log "DC01: dcdiag"
gc_host "$DC01_NAME" 240000 -Command "dcdiag /test:services /q; 'DCDIAG_EXIT=' + \$LASTEXITCODE" | tail -5 > "$EVID/${BR}-dcdiag.txt"

# secure channel on the member servers
for vm in "$CA01_NAME" "$SRV01_NAME"; do
    log "$vm: secure channel"
    gc_host "$vm" 180000 -Command "& 'C:\lab\94-repair-securechannel.ps1'" | tail -12 > "$EVID/${BR}-securechannel-${vm}.txt"
done

log "CA01: crl republish"
gc_host "$CA01_NAME" 180000 -Command "& 'C:\lab\w3b12-02-ca01-crl.ps1'" | tail -25 > "$EVID/${BR}-crl.txt"

log "DC01: CRL cache purge + KDC restart"
gc_host "$DC01_NAME" 180000 -Command "& 'C:\lab\w3b12-03-dc01-kdc-refresh.ps1'" | tail -20 > "$EVID/${BR}-kdc-refresh.txt"

# --- PKINIT as alice ---
log "kali: alice PKINIT"
kali "mkdir -p /tmp/2C/$BR && cd /tmp/2C/$BR && rm -f alice*"
kali "cd /tmp/2C/$BR && for i in 1 2 3; do timeout 120 certipy req -u alice@lab.local -p 'P@ssw0rd-alice' -ca LAB-CA01-CA -template User -dc-ip 10.0.0.10 -target 10.0.0.11 -ns 10.0.0.10 -ldap-scheme ldap -out alice > req.txt 2>&1 && break; sleep 20; done; timeout 120 certipy auth -pfx alice.pfx -dc-ip 10.0.0.10 -ns 10.0.0.10 > auth.txt 2>&1; echo RC=\$?"
kali "cd /tmp/2C/$BR && tar czf - ." 2>/dev/null | tar xzf - -C "$EVID" 2>/dev/null
log "PKINIT result:"
grep -aE 'Got TGT|NT hash|KDC_ERR|error|Request ID' "$EVID/req.txt" "$EVID/auth.txt" 2>/dev/null | head -8 | tee -a "$EVID/pkinit-summary.txt"

# --- power everything off ---
for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do
    gc_host "$vm" 60000 -Command "Stop-Computer -Force" >/dev/null 2>&1 || true
done
for vm in "$DC01_NAME" "$CA01_NAME" "$SRV01_NAME"; do
    deadline=$(( $(date +%s) + 240 ))
    while [ "$(date +%s)" -lt "$deadline" ] && [ "$(vm_state "$vm")" != "poweroff" ]; do sleep 5; done
    [ "$(vm_state "$vm")" = "poweroff" ] || "$VBM" controlvm "$vm" poweroff >/dev/null 2>&1
done
"$VBM" controlvm kali-linux-2025.2 acpipowerbutton >/dev/null 2>&1 || true
log "state: DC01=$(vm_state "$DC01_NAME") CA01=$(vm_state "$CA01_NAME") SRV01=$(vm_state "$SRV01_NAME")"
log "branch $BR verification done"
