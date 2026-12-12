#!/usr/bin/env bash
# vmctl.sh - clean off/on/status for one lab VM, with bounded waits.
#   ./w3b12/vmctl.sh ESC-CA01 off
#   ./w3b12/vmctl.sh ESC-CA01 on
#   ./w3b12/vmctl.sh ESC-CA01 status
set -uo pipefail
cd "$(dirname "$0")/.."
source ./00-lab-vars.sh
VM="${1:?vm}"; ACTION="${2:?action}"

state() { "$VBM" showvminfo "$VM" --machinereadable 2>/dev/null | sed -n 's/^VMState="\(.*\)"/\1/p'; }

case "$ACTION" in
  status) state ;;
  off)
    if [ "$(state)" != "poweroff" ]; then
      "$VBM" guestcontrol "$VM" run --exe 'C:\Windows\System32\shutdown.exe' \
        --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 30000 \
        -- /s /t 0 /f >/dev/null 2>&1 || true
      deadline=$(( $(date +%s) + 300 ))
      while [ "$(state)" != "poweroff" ] && [ "$(date +%s)" -lt "$deadline" ]; do sleep 5; done
      [ "$(state)" = "poweroff" ] || { echo "forcing poweroff"; "$VBM" controlvm "$VM" poweroff >/dev/null 2>&1; sleep 5; }
    fi
    echo "$VM state=$(state)"
    ;;
  on)
    [ "$(state)" = "running" ] || "$VBM" startvm "$VM" --type headless >/dev/null 2>&1
    deadline=$(( $(date +%s) + 600 )); up=0
    while [ "$(date +%s)" -lt "$deadline" ]; do
      if timeout 40 "$VBM" guestcontrol "$VM" run --exe 'C:\Windows\System32\cmd.exe' \
           --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 25000 \
           -- /c "echo GUEST_READY" 2>/dev/null | tr -d '\r' | grep -q GUEST_READY; then up=1; break; fi
      sleep 15
    done
    echo "$VM state=$(state) ready=$up"
    ;;
  *) echo "usage: $0 <vm> off|on|status" >&2; exit 2 ;;
esac
