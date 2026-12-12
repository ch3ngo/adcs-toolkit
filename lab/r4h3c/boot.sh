#!/usr/bin/env bash
# r4h3c/boot.sh - restore esc-full / esc-full-rsat, apply NEM tuning, boot one
# guest at a time (DC01, CA01, Kali) and wait for each. Block 3c, 11/12/2026.
set -uo pipefail
VBM='VBoxManage'
ADMIN_USER=Administrator
ADMIN_PASS='P@ssw0rd'
LOG=/tmp/adcs-lab/boot-3c.log
mkdir -p /tmp/adcs-lab
: > "$LOG"

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$LOG"; }
state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }

restore() {
    local vm="$1" snap="$2"
    local st; st=$(state "$vm")
    if [ "$st" = "saved" ]; then log "$vm: discardstate"; "$VBM" discardstate "$vm" >>"$LOG" 2>&1; fi
    log "$vm: restore $snap"
    "$VBM" snapshot "$vm" restore "$snap" >>"$LOG" 2>&1 || { log "$vm: RESTORE FAILED"; return 1; }
    log "$vm: NEM tuning"
    "$VBM" modifyvm "$vm" --cpus 1 --paravirtprovider hyperv --large-pages off >>"$LOG" 2>&1 || log "$vm: modifyvm failed"
}

wait_guest() {
    local vm="$1" deadline=$(( $(date +%s) + 1200 ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        if "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\cmd.exe' \
             --username "$ADMIN_USER" --password "$ADMIN_PASS" \
             --wait-stdout --timeout 20000 -- /c echo GUEST_READY 2>/dev/null \
             | tr -d '\r' | grep -q GUEST_READY; then log "$vm: guest ready"; return 0; fi
        sleep 15
    done
    log "$vm: GUEST TIMEOUT"; return 1
}

restore ESC-DC01 esc-full || exit 1
restore ESC-CA01 esc-full || exit 1
restore ESC-SRV01 esc-full-rsat || exit 1
restore kali-linux-2025.2 adcs-lab-attacker || exit 1

log "DC01 start"; "$VBM" startvm ESC-DC01 --type headless >>"$LOG" 2>&1
wait_guest ESC-DC01 || exit 1
log "CA01 start (settle 20s)"; sleep 20; "$VBM" startvm ESC-CA01 --type headless >>"$LOG" 2>&1
wait_guest ESC-CA01 || exit 1
log "SRV01 start"; "$VBM" startvm ESC-SRV01 --type headless >>"$LOG" 2>&1
wait_guest ESC-SRV01 || exit 1
log "Kali start"; "$VBM" startvm kali-linux-2025.2 --type headless >>"$LOG" 2>&1
log "waiting for Kali SSH"
deadline=$(( $(date +%s) + 600 ))
until timeout 8 bash -c 'cat < /dev/null > /dev/tcp/10.0.1.154/22' 2>/dev/null; do
    [ "$(date +%s)" -gt "$deadline" ] && { log "Kali: SSH TIMEOUT"; exit 1; }
    sleep 5
done
log "Kali: SSH up"
for vm in ESC-DC01 ESC-CA01 ESC-SRV01; do
    printf '%s cpus=%s paravirt=%s\n' "$vm" \
      "$("$VBM" showvminfo "$vm" --machinereadable | tr -d '\r' | sed -n 's/^cpus="\(.*\)"/\1/p')" \
      "$("$VBM" showvminfo "$vm" --machinereadable | tr -d '\r' | sed -n 's/^paravirtprovider="\(.*\)"/\1/p')" | tee -a "$LOG"
done
log BOOT_DONE
