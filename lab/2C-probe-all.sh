#!/usr/bin/env bash
# 2C-probe-all.sh <branch> [extra] - boot DC01, CA01 and Kali at the branch's
# current snapshots, run the base behaviour probe, optionally the extra probes,
# then power everything off. SRV01 stays off to keep only two Windows VMs on the
# host during the probe.
#
# Usage: ./2C-probe-all.sh patched-3932 extra
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh
BR="${1:?branch}"; WANT_EXTRA="${2:-}"
KALI='kali@10.0.1.154'; ASKPASS=/tmp/adcs-lab/askpass.sh
printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"
log() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }
vm_state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }
wait_guest() { local vm="$1"; local d=$(( $(date +%s) + 900 )); while [ "$(date +%s)" -lt "$d" ]; do "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\cmd.exe' --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 20000 -- /c echo GUEST_READY 2>/dev/null | tr -d '\r' | grep -q GUEST_READY && return 0; sleep 10; done; return 1; }

for vm in "$DC01_NAME" "$CA01_NAME"; do [ "$(vm_state "$vm")" = "poweroff" ] || { log "$vm not poweroff"; exit 1; }; done
# the NEM freeze also hits runtime sessions at 2 vCPU (see build-log,
# wave 2C-tuned): apply the same tuning to the probe session
for vm in "$DC01_NAME" "$CA01_NAME"; do
    log "$vm: restore $BR"
    "$VBM" snapshot "$vm" restore "$BR" 2>&1 | tr -d '\r' | tail -1
    "$VBM" discardstate "$vm" >/dev/null 2>&1 || true
    [ "$(vm_state "$vm")" = "poweroff" ] || { log "$vm: not poweroff after restore"; exit 1; }
    "$VBM" modifyvm "$vm" --cpus 1 --paravirtprovider hyperv --large-pages off >/dev/null 2>&1 \
        || log "$vm: tuning modifyvm failed"
done
"$VBM" startvm "$DC01_NAME" --type headless >/dev/null 2>&1
wait_guest "$DC01_NAME" || { log "DC01 guest timeout"; exit 1; }
log "DC01 ready"; sleep 60
"$VBM" startvm "$CA01_NAME" --type headless >/dev/null 2>&1
wait_guest "$CA01_NAME" || { log "CA01 guest timeout"; exit 1; }
log "CA01 ready"; sleep 30
"$VBM" startvm kali-linux-2025.2 --type headless >/dev/null 2>&1 || true
for i in $(seq 1 40); do SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 "$KALI" 'echo KALI_READY' 2>/dev/null | grep -q KALI_READY && break; sleep 5; done
# CA warm-up: on 3932 the CA serves certutil -ping but refuses/queues the first
# enrollments for up to ~30 minutes after a boot. certutil -CRL only produces a
# new CRL once the CA is really warm, so loop on that (max 40 min).
log "CA warm-up wait (max 40 min)"
WARM=0
wd=$(( $(date +%s) + 2400 ))
while [ "$(date +%s)" -lt "$wd" ]; do
    out=$("$VBM" guestcontrol "$CA01_NAME" run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 120000 -- -NoProfile -Command "\$t = (Get-Item 'C:\Windows\System32\CertSrv\CertEnroll\LAB-CA01-CA.crl' -ErrorAction SilentlyContinue).LastWriteTime; certutil -CRL | Out-Null; \$t2 = (Get-Item 'C:\Windows\System32\CertSrv\CertEnroll\LAB-CA01-CA.crl' -ErrorAction SilentlyContinue).LastWriteTime; if (\$t2 -and \$t2 -gt (Get-Date).AddMinutes(-3)) { 'CA_WARM' } else { 'CA_COLD' }" 2>/dev/null | tr -d '\r')
    if printf '%s' "$out" | grep -q CA_WARM; then WARM=1; break; fi
    sleep 60
done
[ "$WARM" -eq 1 ] && log "CA warm" || log "CA still cold after 40 min, probing anyway"
log "probe $BR"
./2C-probe-branch.sh "$BR"
if [ "$WANT_EXTRA" = "extra" ]; then log "extra probes $BR"; ./2C-probe-extra.sh "$BR"; fi
for vm in "$DC01_NAME" "$CA01_NAME"; do "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 60000 -- -NoProfile -Command "Stop-Computer -Force" >/dev/null 2>&1 || true; done
for vm in "$DC01_NAME" "$CA01_NAME"; do d=$(( $(date +%s) + 240 )); while [ "$(date +%s)" -lt "$d" ] && [ "$(vm_state "$vm")" != "poweroff" ]; do sleep 5; done; [ "$(vm_state "$vm")" = "poweroff" ] || "$VBM" controlvm "$vm" poweroff >/dev/null 2>&1; done
"$VBM" controlvm kali-linux-2025.2 acpipowerbutton >/dev/null 2>&1 || true
log "done $BR: $(vm_state "$DC01_NAME")/$(vm_state "$CA01_NAME")"
