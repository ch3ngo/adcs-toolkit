#!/usr/bin/env bash
# r4h3c/teardown.sh - shut down, restore esc-full / esc-full-rsat, discard the
# saved state a restore brings back, re-apply NEM tuning, leave everything off.
# 11/12/2026.
set -uo pipefail
VBM='VBoxManage'
LOG=/tmp/adcs-lab/teardown-3c.log
: > "$LOG"
log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$LOG"; }
state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }

log "Kali poweroff via SSH"
ASKPASS=/tmp/adcs-lab/askpass.sh
printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"
SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null kali@10.0.1.154 'echo kali | sudo -S poweroff' >/dev/null 2>&1 || true

for vm in ESC-DC01 ESC-CA01 ESC-SRV01; do
    case "$(state "$vm")" in
        running|paused)
            log "$vm: guest shutdown"
            "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\shutdown.exe' \
              --username Administrator --password 'P@ssw0rd' \
              --wait-stdout --timeout 30000 -- /s /t 0 /f >/dev/null 2>&1 || true ;;
        *) log "$vm: state $(state "$vm")" ;;
    esac
done

for vm in ESC-DC01 ESC-CA01 ESC-SRV01 kali-linux-2025.2; do
    deadline=$(( $(date +%s) + 240 ))
    while [ "$(state "$vm")" != "poweroff" ] && [ "$(date +%s)" -lt "$deadline" ]; do sleep 5; done
    if [ "$(state "$vm")" != "poweroff" ]; then
        log "$vm: forcing poweroff"
        "$VBM" controlvm "$vm" poweroff >>"$LOG" 2>&1 || true
        sleep 5
    fi
    log "$vm: $(state "$vm")"
done

restore() {
    local vm="$1" snap="$2"
    log "$vm: restore $snap"
    "$VBM" snapshot "$vm" restore "$snap" >>"$LOG" 2>&1 || { log "$vm: RESTORE FAILED"; return 1; }
    if [ "$(state "$vm")" = "saved" ]; then log "$vm: discardstate"; "$VBM" discardstate "$vm" >>"$LOG" 2>&1; fi
    log "$vm: re-apply NEM tuning"
    "$VBM" modifyvm "$vm" --cpus 1 --paravirtprovider hyperv --large-pages off >>"$LOG" 2>&1 || log "$vm: modifyvm FAILED"
}
restore ESC-DC01 esc-full
restore ESC-CA01 esc-full
restore ESC-SRV01 esc-full-rsat

log "final state"
for vm in ESC-DC01 ESC-CA01 ESC-SRV01 kali-linux-2025.2; do
    printf '%s state=%s cpus=%s paravirt=%s largepages=%s snapshot=%s\n' "$vm" \
      "$(state "$vm")" \
      "$("$VBM" showvminfo "$vm" | tr -d '\r' | sed -n 's/^Number of CPUs: *//p')" \
      "$("$VBM" showvminfo "$vm" | tr -d '\r' | sed -n 's/^Paravirtualization Interface: *//p')" \
      "$("$VBM" showvminfo "$vm" | tr -d '\r' | sed -n 's/^Large Pages: *//p')" \
      "$("$VBM" showvminfo "$vm" --machinereadable | tr -d '\r' | sed -n 's/^CurrentSnapshotName="\(.*\)"/\1/p')" | tee -a "$LOG"
done
log "disk:"; df -h / | tail -1 | tee -a "$LOG"
log TEARDOWN_DONE
