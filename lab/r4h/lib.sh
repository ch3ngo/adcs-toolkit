#!/usr/bin/env bash
# r4h/lib.sh - shared helpers for R4-hypotheses block. Source, do not run.
LAB="/opt/adcs-lab/lab"
BASE="/opt/adcs-lab"
. "$LAB/00-lab-vars.sh"
EVID="$BASE/evidence/05-retests/r4-hypotheses"
KALI='kali@10.0.1.154'
ASKPASS=/tmp/adcs-lab/askpass.sh
ADMIN_SID="S-1-5-21-1111111111-2222222222-3333333333-500"
BOB_SID="S-1-5-21-1111111111-2222222222-3333333333-1104"
ALICE_SID="S-1-5-21-1111111111-2222222222-3333333333-1103"
printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"

BR="esc-full"

log() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }

guard_branch() {
    local want="${1:-$BR}" vm="${2:-$DC01_NAME}" snap
    snap=$("$VBM" showvminfo "$vm" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^CurrentSnapshotName="\(.*\)"/\1/p')
    [ "$snap" = "$want" ] || { echo "WRONG BRANCH: $vm is at $snap, expected $want"; exit 2; }
}

kali() {
    timeout "${2:-45}" bash -c "SSH_ASKPASS=$ASKPASS SSH_ASKPASS_REQUIRE=force setsid -w ssh \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=20 \
        $KALI \"export PATH=/home/labuser/.local/bin:/home/labuser/cep/bin:\\\$PATH; unset KRB5CCNAME; cd /tmp/r4h/\${BR:-x}; $1\"" 2>&1 | grep -v '^Warning: Permanently added'
}

kali_raw() {
    timeout "${2:-45}" bash -c "SSH_ASKPASS=$ASKPASS SSH_ASKPASS_REQUIRE=force setsid -w ssh \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=20 \
        $KALI \"export PATH=/home/labuser/.local/bin:/home/labuser/cep/bin:\\\$PATH; unset KRB5CCNAME; $1\"" 2>&1 | grep -v '^Warning: Permanently added'
}

gc() {
    local vm="$1" t="$2"; shift 2; local out
    for i in 1 2 3 4; do
        out=$("$VBM" guestcontrol "$vm" run \
            --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
            --username "$ADMIN_USER" --password "$ADMIN_PASS" \
            --wait-stdout --wait-stderr --timeout "$t" \
            -- -NoProfile -NonInteractive -ExecutionPolicy Bypass "$@" 2>&1 | tr -d '\r')
        printf '%s' "$out" | grep -q 'Error starting guest session' || { printf '%s\n' "$out"; return 0; }
        sleep 30
    done
    printf '%s\n' "$out"; return 1
}

gc_cmd() {
    local vm="$1" t="$2"; shift 2
    "$VBM" guestcontrol "$vm" run \
        --exe 'C:\Windows\System32\cmd.exe' \
        --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        --wait-stdout --wait-stderr --timeout "$t" \
        -- /c "$@" 2>&1 | tr -d '\r'
}

push() {
    local vm="$1" f="$2"
    cp "$f" "${LAB_BASE}/staging/$(basename "$f")"
    "$VBM" guestcontrol "$vm" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        "${LAB_BASE_WIN}\\staging\\$(basename "$f")" "C:\\lab\\$(basename "$f")" >/dev/null 2>&1
}

pull() {
    local vm="$1" src="$2" dst="$3"; mkdir -p "$(dirname "$dst")"; local i
    for i in 1 2 3; do
        "$VBM" guestcontrol "$vm" copyfrom --username "$ADMIN_USER" --password "$ADMIN_PASS" \
            "$src" "${LAB_BASE_WIN}\\staging\\$(basename "$dst")" >/dev/null 2>&1 \
            && cp "${LAB_BASE}/staging/$(basename "$dst")" "$dst" 2>/dev/null && [ -s "$dst" ] && return 0
        sleep 4
    done
    return 1
}
