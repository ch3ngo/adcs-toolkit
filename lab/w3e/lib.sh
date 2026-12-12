#!/usr/bin/env bash
# lib.sh - shared helpers for the Wave 3 block 5 drivers (h19-matrix.sh etc.).
# Source AFTER cd lab/ and source ./00-lab-vars.sh.

ASKPASS=/tmp/adcs-lab/askpass.sh
if [ ! -x "$ASKPASS" ]; then printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"; fi

ssh_kali() {
    SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
        kali@10.0.1.154 "$@" 2>&1
}

gcasync_start() { ./w3e/gcasync.sh "$@"; }
gcwait_log()   { ./w3e/gcwait.sh "$@"; }

gc_cmd() {  # gc_cmd <vm> <cmdline>
    "$VBM" guestcontrol "$1" run --exe 'C:\Windows\System32\cmd.exe' \
        --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 120000 \
        -- /c "$2" 2>&1 | tr -d '\r'
}

wait_ready() {  # wait_ready <vm> [limit]
    local vm="$1" limit="${2:-600}" deadline=$(( $(date +%s) + ${2:-600} ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        if gc_cmd "$vm" "echo GUEST_READY" 2>/dev/null | grep -q GUEST_READY; then
            echo "[wait_ready] $vm ready"
            return 0
        fi
        sleep 15
    done
    echo "[wait_ready] $vm NOT ready after ${limit}s"
    return 1
}

dc_dump() {  # dc_dump "<args>"
    gcasync_start ESC-DC01 ps/W3E-02-dc01-store-dump.ps1 "$1" >/dev/null
    gcwait_log ESC-DC01 W3E-02-dc01-store-dump.ps1 600 \
        | grep -vE '^(Windows PowerShell|Copyright|Install the latest|\*+|\s*$)'
}

dc_action() {  # dc_action <action> [extra args]
    local act="$1"; shift
    gcasync_start ESC-DC01 ps/W3E-03-dc01-h19-action.ps1 "-Action $act ${*:-}" >/dev/null
    gcwait_log ESC-DC01 W3E-03-dc01-h19-action.ps1 300 \
        | grep -vE '^(Windows PowerShell|Copyright|Install the latest|\*+|\s*$)'
}

dc_reboot() {
    echo "[reboot] DC01"
    gcasync_start ESC-DC01 ps/W3E-03-dc01-h19-action.ps1 '-Action reboot' >/dev/null
    sleep 25
    # wait for the VM to come back and the guest agent to answer
    wait_ready ESC-DC01 900
    dc_timesync
}

dc_timesync() {
    local kali_epoch dc_epoch delta
    kali_epoch=$(date +%s)
    dc_epoch=$(gc_cmd ESC-DC01 'powershell -NoProfile -Command "[int][double]::Parse((Get-Date -UFormat %s))"' | tr -d '\r' | tail -1)
    if ! printf '%s' "$dc_epoch" | grep -qE '^[0-9]+$'; then echo "[timesync] could not read DC time"; return; fi
    delta=$(( kali_epoch - dc_epoch ))
    echo "[timesync] skew=${delta}s"
    if [ "${delta#-}" -gt 60 ]; then
        gc_cmd ESC-DC01 "powershell -NoProfile -Command \"Set-Date -Adjust ([TimeSpan]::FromSeconds($delta)) | Out-Null; (Get-Date).ToUniversalTime().ToString('s')\"" | tail -1
    fi
}
