#!/usr/bin/env bash
# r3/lib.sh - shared helpers for the R3 re-test block. Source, do not run.
LAB="/opt/adcs-lab/lab"
BASE="/opt/adcs-lab"
. "$LAB/00-lab-vars.sh"
EVID="${EVID:-$BASE/evidence/05-retests/r3}"
KALI='kali@10.0.1.154'
ASKPASS=/tmp/adcs-lab/askpass.sh
ADMIN_SID="${ADMIN_SID:-S-1-5-21-1111111111-2222222222-3333333333-500}"
BOB_SID="${BOB_SID:-S-1-5-21-1111111111-2222222222-3333333333-1104}"
printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"

log() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }
guard_branch() { local want="${1:-$BR}" vm="${2:-$DC01_NAME}" snap
    snap=$("$VBM" showvminfo "$vm" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^CurrentSnapshotName="\(.*\)"/\1/p')
    [ "$snap" = "$want" ] || { echo "WRONG BRANCH: $vm is at $snap, expected $want"; exit 2; }
}
kali() { SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=20 \
    "$KALI" "export PATH=\$HOME/.local/bin:\$HOME/cep/bin:\$PATH; unset KRB5CCNAME; cd /tmp/r3/${BR:-x}; $1" 2>/dev/null; }
kali_raw() { SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=20 \
    "$KALI" "export PATH=\$HOME/.local/bin:\$HOME/cep/bin:\$PATH; unset KRB5CCNAME; $1" 2>/dev/null; }
gc() { local vm="$1" t="$2"; shift 2; local out
    for i in 1 2 3 4; do
        out=$("$VBM" guestcontrol "$vm" run \
            --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
            --username "$ADMIN_USER" --password "$ADMIN_PASS" \
            --wait-stdout --wait-stderr --timeout "$t" \
            -- -NoProfile -NonInteractive -ExecutionPolicy Bypass "$@" 2>&1 | tr -d '\r')
        printf '%s' "$out" | grep -q 'Error starting guest session' || { printf '%s\n' "$out"; return 0; }
        sleep 30
    done
    printf '%s\n' "$out"; return 1; }
push() { local vm="$1" f="$2"; cp "$f" "${LAB_BASE}/staging/$(basename "$f")"; "$VBM" guestcontrol "$vm" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" "${LAB_BASE_WIN}\\staging\\$(basename "$f")" "C:\\lab\\$(basename "$f")" >/dev/null 2>&1; }
pull() { local vm="$1" src="$2" dst="$3"; mkdir -p "$(dirname "$dst")"; local i
    for i in 1 2 3; do
        "$VBM" guestcontrol "$vm" copyfrom --username "$ADMIN_USER" --password "$ADMIN_PASS" "$src" "${LAB_BASE_WIN}\\staging\\$(basename "$dst")" >/dev/null 2>&1 \
            && cp "${LAB_BASE}/staging/$(basename "$dst")" "$dst" 2>/dev/null && [ -s "$dst" ] && return 0
        sleep 4
    done
    return 1; }

# Push the R3 PS helpers to both hosts once per boot.
r3_push_ps() {
    push "$DC01_NAME" "$LAB/r3/ps/r3-21-dc-config.ps1"
    push "$DC01_NAME" "$LAB/ps/2C-20b-kdc-events-full.ps1"
    push "$CA01_NAME" "$LAB/r3/ps/r3-20-ca-config.ps1"
}

# set_dc <scbe> <cmm> <tag>  ('' means leave alone, 'absent' means delete)
set_dc() {
    local scbe="$1" cmm="$2" tag="$3" sd="${OUT:-$EVID/${BR:-x}}" try
    local a="-Scbe '$scbe' -Cmm '$cmm' -Tag '$tag'"
    for try in 1 2 3; do
        gc "$DC01_NAME" 150000 -Command "& 'C:\lab\r3-21-dc-config.ps1' $a" | tail -12
        pull "$DC01_NAME" "C:\\lab\\export\\r3-dc-$tag.txt" "$sd/state-dc-$tag.txt"
        grep -aq 'after_scbe=' "$sd/state-dc-$tag.txt" 2>/dev/null && return 0
        log "  set_dc $tag pull missing, retry $try"; sleep 10
    done
    return 1
}
set_ca() {
    local ef="$1" de="$2" tag="$3" nr="${4:-}" sd="${OUT:-$EVID/${BR:-x}}" try
    local a="-SetEditFlags '$ef' -DisableExt '$de' -Tag '$tag'"
    [ "$nr" = "norestart" ] && a="$a -NoRestart"
    for try in 1 2 3; do
        gc "$CA01_NAME" 300000 -Command "& 'C:\lab\r3-20-ca-config.ps1' $a" | tail -16
        pull "$CA01_NAME" "C:\\lab\\export\\r3-ca-$tag.txt" "$sd/state-ca-$tag.txt"
        grep -aq 'module_EditFlags_after=' "$sd/state-ca-$tag.txt" 2>/dev/null && return 0
        log "  set_ca $tag pull missing, retry $try"; sleep 10
    done
    return 1
}
kdc_events() { # kdc_events <tag> <minutes>
    local tag="$1" m="${2:-6}" sd="${OUT:-$EVID/${BR:-x}}"
    gc "$DC01_NAME" 300000 -Command "& 'C:\lab\2C-20b-kdc-events-full.ps1' -WindowMinutes $m -Tag '$tag' -EnableChannel" | tail -3
    pull "$DC01_NAME" "C:\\lab\\export\\2C-kdc-$tag.txt" "$sd/kdc-$tag.txt"
}

# cert_inspect <name> : pfx -> pem, text, carrier markers. Runs on Kali in cwd.
cert_inspect() {
    local n="$1"
    kali "certipy cert -pfx $n.pfx -nokey -out $n.pem >/dev/null 2>&1; openssl x509 -in $n.pem -outform DER 2>/dev/null > $n.der; openssl x509 -in $n.pem -text -noout > $n-cert.txt 2>&1; \
      if xxd -p $n.der | tr -d '\n' | grep -q 06092b0601040182371902; then echo 'SID_EXT=PRESENT' > $n-carrier.txt; else echo 'SID_EXT=ABSENT' > $n-carrier.txt; fi; \
      if strings $n.der | grep -q 'tag:microsoft.com,2022-09-14:sid:'; then echo 'SAN_URL=PRESENT' >> $n-carrier.txt; else echo 'SAN_URL=ABSENT' >> $n-carrier.txt; fi; \
      strings $n.der | grep -o 'tag:microsoft.com,2022-09-14:sid:[0-9-]*' | head -1 >> $n-carrier.txt"
}

req_user() { # req_user <out> <extra args...>
    local out="$1"; shift
    kali "timeout 180 certipy req -u alice@lab.local -p 'P@ssw0rd-alice' -ca LAB-CA01-CA -dc-ip 10.0.0.10 -ns 10.0.0.10 -target 10.0.0.11 -template User $* -out $out > $out-req.txt 2>&1; echo RC=\$? >> $out-req.txt"
}
req_tpl() { # req_tpl <out> <template> <extra args...>
    local out="$1" tpl="$2"; shift 2
    kali "rm -f $out.pfx $out.pem $out.der; timeout 180 certipy req -u alice@lab.local -p 'P@ssw0rd-alice' -ca LAB-CA01-CA -dc-ip 10.0.0.10 -ns 10.0.0.10 -target 10.0.0.11 -template $tpl $* -out $out > $out-req.txt 2>&1; echo RC=\$? >> $out-req.txt"
}
auth_pfx() { # auth_pfx <pfx> <label> [extra args]
    local pfx="$1" label="$2"; shift 2
    kali "rm -f $label.ccache; KRB5CCNAME=/tmp/r3/${BR:-x}/$label.ccache timeout 150 certipy auth -pfx $pfx -dc-ip 10.0.0.10 -ns 10.0.0.10 $* > $label.txt 2>&1; echo RC=\$? >> $label.txt"
}
pull_kali_dir() { # pull_kali_dir <hostdir> <localdir>
    local h="$1" l="$2"; mkdir -p "$l"
    SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$KALI" \
        "cd $h && tar czf - . 2>/dev/null" 2>/dev/null | tar xzf - -C "$l" 2>/dev/null
}
summary_auth() { grep -aE 'Got TGT|Got hash|KDC_ERR|Using principal|Saving credential|NT hash|error|Error|Authenticated|Authentication' "$1" 2>/dev/null | head -8; }
