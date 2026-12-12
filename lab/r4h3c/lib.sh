#!/usr/bin/env bash
# r4h3c/lib.sh - helpers for block 3c (rows 54, 56, 50). Source, do not run.
LAB="/opt/adcs-lab/lab"
BASE="/opt/adcs-lab"
. "$LAB/00-lab-vars.sh"
EVID="$BASE/evidence/04-hypotheses"
BLK="$LAB/r4h3c"
KALI='kali@10.0.1.154'
ASKPASS=/tmp/adcs-lab/askpass.sh
ALICE_SID='S-1-5-21-1111111111-2222222222-3333333333-1103'
printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"

log() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }
guard_branch() { local want="${1:-esc-full}" vm="${2:-$DC01_NAME}" snap
    snap=$("$VBM" showvminfo "$vm" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^CurrentSnapshotName="\(.*\)"/\1/p')
    [ "$snap" = "$want" ] || { echo "WRONG BRANCH: $vm is at $snap, expected $want"; exit 2; }
}
kali() { SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=20 \
    "$KALI" "export PATH=\$HOME/.local/bin:\$PATH; unset KRB5CCNAME; mkdir -p /tmp/3c; cd /tmp/3c; $1" 2>&1; }
gc() { local vm="$1" t="$2"; shift 2
    "$VBM" guestcontrol "$vm" run \
        --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
        --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        --wait-stdout --wait-stderr --timeout "$t" \
        -- -NoProfile -NonInteractive -ExecutionPolicy Bypass "$@" 2>&1 | tr -d '\r'; }
push() { local vm="$1" f="$2"
    mkdir -p "${LAB_BASE}/staging"; cp "$f" "${LAB_BASE}/staging/$(basename "$f")"
    "$VBM" guestcontrol "$vm" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        "${LAB_BASE_WIN}\\staging\\$(basename "$f")" "C:\\lab\\$(basename "$f")" >/dev/null 2>&1; }
pull() { local vm="$1" src="$2" dst="$3" i
    mkdir -p "$(dirname "$dst")"
    for i in 1 2 3; do
        "$VBM" guestcontrol "$vm" copyfrom --username "$ADMIN_USER" --password "$ADMIN_PASS" \
            "$src" "${LAB_BASE_WIN}\\staging\\$(basename "$dst")" >/dev/null 2>&1 \
            && cp "${LAB_BASE}/staging/$(basename "$dst")" "$dst" 2>/dev/null && [ -s "$dst" ] && return 0
        sleep 4
    done
    return 1; }
