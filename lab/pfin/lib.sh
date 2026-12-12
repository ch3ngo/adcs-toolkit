#!/usr/bin/env bash
# pfin/lib.sh - helpers for the patched-final block (rows 5, 18, 26, 30, 32, 35).
# Source, do not run.
LAB="/opt/adcs-lab/lab"
BASE="/opt/adcs-lab"
. "$LAB/00-lab-vars.sh"
. "$LAB/r3/lib.sh"
EVID="$BASE/evidence/05-retests/pfin"
KALI='kali@10.0.1.154'
ASKPASS=/tmp/adcs-lab/askpass.sh
export EVID
mkdir -p "$EVID"

# Kali workdir is /tmp/pfin (tmpfs; recreate after every Kali boot).
kw() { SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=20 \
    "$KALI" "export PATH=\$HOME/.local/bin:\$HOME/cep/bin:\$PATH; unset KRB5CCNAME; mkdir -p /tmp/pfin; cd /tmp/pfin; $1" 2>/dev/null; }

kput() { # kput <local> <name-on-kali>
    local f="$1" n="${2:-$(basename "$1")}"
    SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$KALI" \
        "mkdir -p /tmp/pfin && cat > /tmp/pfin/$n" < "$f" 2>/dev/null
}

kget() { # kget <name-on-kali> <local>
    mkdir -p "$(dirname "$2")"
    SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$KALI" \
        "cat /tmp/pfin/$1" 2>/dev/null > "$2"
}

pull_kali_pfin() { # pull_kali_pfin <localdir>
    mkdir -p "$1"
    SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$KALI" \
        "cd /tmp/pfin && tar czf - . 2>/dev/null" 2>/dev/null | tar xzf - -C "$1" 2>/dev/null
}

gc2() { # gc2 <vm> <timeout-ms> <command string>
    local vm="$1" t="$2"; shift 2; local out
    for i in 1 2 3 4; do
        out=$("$VBM" guestcontrol "$vm" run \
            --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
            --username "$ADMIN_USER" --password "$ADMIN_PASS" \
            --wait-stdout --wait-stderr --timeout "$t" \
            -- -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$*" 2>&1 | tr -d '\r')
        printf '%s' "$out" | grep -q 'Error starting guest session' || { printf '%s\n' "$out"; return 0; }
        sleep 20
    done
    printf '%s\n' "$out"; return 1
}

# set_dc <scbe> <cmm> <tag>  ('' leaves alone, 'absent' deletes) - wine of r3 helper
set_dc2() {
    local scbe="$1" cmm="$2" tag="$3" sd="${OUT:?}" try
    for try in 1 2 3; do
        gc2 "$DC01_NAME" 150000 "& 'C:\lab\r3-21-dc-config.ps1' -Scbe '$scbe' -Cmm '$cmm' -Tag '$tag'" | tail -12
        pull "$DC01_NAME" "C:\\lab\\export\\r3-dc-$tag.txt" "$sd/state-dc-$tag.txt"
        grep -aq 'after_scbe=' "$sd/state-dc-$tag.txt" 2>/dev/null && return 0
        log "  set_dc $tag pull missing, retry $try"; sleep 8
    done
    return 1
}

# set_ca <editflags> <disableext> <tag> [norestart]
set_ca2() {
    local ef="$1" de="$2" tag="$3" nr="${4:-}" sd="${OUT:?}" try a
    a="-SetEditFlags '$ef' -DisableExt '$de' -Tag '$tag'"
    [ "$nr" = "norestart" ] && a="$a -NoRestart"
    for try in 1 2 3; do
        gc2 "$CA01_NAME" 300000 "& 'C:\lab\r3-20-ca-config.ps1' $a" | tail -16
        pull "$CA01_NAME" "C:\\lab\\export\\r3-ca-$tag.txt" "$sd/state-ca-$tag.txt"
        grep -aq 'module_EditFlags_after=' "$sd/state-ca-$tag.txt" 2>/dev/null && return 0
        log "  set_ca $tag pull missing, retry $try"; sleep 8
    done
    return 1
}

# Kali cert inventory files for a pfx: <name>-cert.txt, <name>-carrier.txt, <name>.der
cinspect() {
    local n="$1"
    kw "certipy cert -pfx $n.pfx -nokey -out $n.pem >/dev/null 2>&1; openssl x509 -in $n.pem -outform DER 2>/dev/null > $n.der; openssl x509 -in $n.pem -text -noout > $n-cert.txt 2>&1; \
      if xxd -p $n.der | tr -d '\n' | grep -q 06092b0601040182371902; then echo 'SID_EXT=PRESENT' > $n-carrier.txt; else echo 'SID_EXT=ABSENT' > $n-carrier.txt; fi; \
      if strings $n.der | grep -q 'tag:microsoft.com,2022-09-14:sid:'; then echo 'SAN_URL=PRESENT' >> $n-carrier.txt; else echo 'SAN_URL=ABSENT' >> $n-carrier.txt; fi"
}

req_esc1() { # req_esc1 <out> <extra...>
    local out="$1"; shift
    kw "rm -f $out.pfx $out.pem $out.der; timeout 180 certipy req -u alice@lab.local -p 'P@ssw0rd-alice' -ca LAB-CA01-CA -dc-ip 10.0.0.10 -ns 10.0.0.10 -target 10.0.0.11 -template ESC1-SAN $* -out $out > $out-req.txt 2>&1; echo RC=\$? >> $out-req.txt"
}

auth2() { # auth2 <pfx> <label> [extra args]
    local pfx="$1" label="$2"; shift 2
    kw "rm -f $label.ccache; KRB5CCNAME=/tmp/pfin/$label.ccache timeout 150 certipy auth -pfx $pfx -dc-ip 10.0.0.10 -ns 10.0.0.10 $* > $label.txt 2>&1; echo RC=\$? >> $label.txt"
}

show_auth() { grep -aE 'Got TGT|Got hash|KDC_ERR|KDC_ERROR|SessionError|Using principal|error|Error' "$1" 2>/dev/null | head -8; }
