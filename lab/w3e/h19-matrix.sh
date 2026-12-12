#!/usr/bin/env bash
# h19-matrix.sh - the NTAuth loading model matrix (Wave 3 block 5, H19).
#
# Rows (issuer / store):
#   A  rogue CA in the DC LocalMachine Root only          (decisive H19 test)
#   B  SubCA in the DC local enterprise NTAuth store only (certutil -addstore -enterprise NTAuth)
#   C  SubCA in AD NTAuthCertificates only
#   D  rogue CA in AD CN=Certification Authorities only
#   E  positive control: rogue CA in AD NTAuth AND in LocalMachine Root
# Columns: no action, certutil -pulse, KDC restart, DC reboot.
# Every cell dumps the stores first (server-side) and then authenticates (Kali).
#
# Usage: ./w3e/h19-matrix.sh [A|B|C|D|E ...]   (default: all)
set -uo pipefail
cd "$(dirname "$0")/.."
source ./00-lab-vars.sh
source ./w3e/lib.sh

EVID=../evidence/03-attacks/h19
mkdir -p "$EVID/matrix"
LOG="$EVID/h19-matrix.log"
say() { printf '\n[%s] ==== %s ====\n' "$(date '+%H:%M:%S')" "$*" | tee -a "$LOG"; }

ROGUE_FP=$(ssh_kali "openssl x509 -in /home/labuser/h19/rogue/rogue.crt -noout -fingerprint -sha1 | cut -d= -f2 | tr -d ':'")
SUB_FP=$(ssh_kali "openssl x509 -in /home/labuser/h19/sub/sub.crt -noout -fingerprint -sha1 | cut -d= -f2 | tr -d ':'")
say "rogue CA sha1=$ROGUE_FP  SubCA sha1=$SUB_FP"

dc_action() {  # dc_action <action> [thumb]
    local act="$1"; shift
    gcasync_start ESC-DC01 ps/W3E-03-dc01-h19-action.ps1 "-Action $act ${*:-}" >/dev/null
    gcwait_log ESC-DC01 W3E-03-dc01-h19-action.ps1 300 | grep -vE '^(Windows PowerShell|Copyright|Install the latest|\*+|\s*$)'
}

cell() {  # cell <name> [thumb]
    local name="$1"; local thumb="${2:-}"
    say "CELL $name : server-side dump"
    local dump
    if [ -n "$thumb" ]; then
        dump=$(dc_dump "-Label $name -Thumb $thumb -Events")
    else
        dump=$(dc_dump "-Label $name -Events")
    fi
    printf '%s\n' "$dump" | tee -a "$LOG" | grep -E 'KDC_STATE|_COUNT=|CHECK |NTAUTH_REG_CERT|ROOT_LOCAL_CERT|EVLOG=|DUMP '
    printf '%s\n' "$dump" > "$EVID/matrix/$name.dump.txt"
    say "CELL $name : authenticate"
    local pfx="/home/labuser/h19/rogue/rogue-admin.pfx"
    case "$name" in B*|C*) pfx="/home/labuser/h19/sub/sub-admin.pfx";; esac
    ssh_kali "bash /home/labuser/h19/auth.sh $pfx $name" | tee -a "$LOG"
}

# ---------------------------------------------------------------- row A ---
row_A() {
    say "ROW A: rogue CA in LocalMachine Root only (decisive H19)"
    dc_action fetch | tail -2
    cell A0-baseline-noroot "$ROGUE_FP"
    dc_action root-add | tail -2
    cell A1-root-noaction "$ROGUE_FP"
    dc_action pulse | tail -2
    cell A2-root-pulse "$ROGUE_FP"
    dc_action kdc-restart | tail -2
    cell A3-root-kdcrestart "$ROGUE_FP"
    dc_reboot
    cell A4-root-reboot "$ROGUE_FP"
    say "ROW A cleanup: remove the rogue CA from the local Root store"
    dc_action root-del "-Thumb $ROGUE_FP" | tail -2
}

# ---------------------------------------------------------------- row B ---
row_B() {
    say "ROW B: SubCA in local enterprise NTAuth only"
    dc_action ntauth-add | tail -3
    cell B1-ntauthlocal-noaction "$SUB_FP"
    dc_action pulse | tail -2
    cell B2-ntauthlocal-pulse "$SUB_FP"
    dc_action kdc-restart | tail -2
    cell B3-ntauthlocal-kdcrestart "$SUB_FP"
    dc_reboot
    cell B4-ntauthlocal-reboot "$SUB_FP"
    dc_action ntauth-del "-Thumb $SUB_FP" | tail -2
}

# ---------------------------------------------------------------- row C ---
row_C() {
    say "ROW C: SubCA in AD NTAuthCertificates only"
    dc_action ad-add-ntauth | tail -2
    dc_action ad-list | tail -6
    cell C0-adntauth-noaction "$SUB_FP"
    dc_action pulse | tail -2
    cell C1-adntauth-pulse "$SUB_FP"
    dc_action kdc-restart | tail -2
    cell C2-adntauth-kdcrestart "$SUB_FP"
    dc_action gpupdate | tail -3
    cell C3-adntauth-gpupdate "$SUB_FP"
    dc_reboot
    cell C4-adntauth-reboot "$SUB_FP"
}

# ---------------------------------------------------------------- row D ---
row_D() {
    say "ROW D: rogue CA in AD CN=Certification Authorities only"
    dc_action root-del "-Thumb $ROGUE_FP" | tail -2   # ensure no local Root copy
    dc_action ad-add-ca | tail -2
    dc_action ad-list | tail -8
    cell D0-adca-noaction "$ROGUE_FP"
    dc_action gpupdate | tail -3
    cell D1-adca-gpupdate "$ROGUE_FP"
    dc_action pulse | tail -2
    cell D2-adca-pulse "$ROGUE_FP"
    dc_action kdc-restart | tail -2
    cell D3-adca-kdcrestart "$ROGUE_FP"
    dc_reboot
    cell D4-adca-reboot "$ROGUE_FP"
}

# ---------------------------------------------------------------- row E ---
row_E() {
    say "ROW E: positive control, rogue CA in AD NTAuth AND LocalMachine Root"
    dc_action ad-add-ntauth | tail -2   # adds the SubCA file? no: ad-add-ntauth uploads H19-sub.cer
    dc_action root-add | tail -2
    cell E0-both "$ROGUE_FP"
}

ROWS=("$@")
[ ${#ROWS[@]} -eq 0 ] && ROWS=(A B C D)
for r in "${ROWS[@]}"; do
    case "$r" in
        A) row_A ;;
        B) row_B ;;
        C) row_C ;;
        D) row_D ;;
        E) row_E ;;
    esac
done
say "cleanup: AD NTAuth and AD CA container back to baseline"
dc_action ad-del-ntauth | tail -2
dc_action ad-del-ca | tail -2
dc_action ad-list | tail -8
say "matrix done"
echo "RESULT: H19_MATRIX_DONE"
