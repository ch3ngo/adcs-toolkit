#!/usr/bin/env bash
# 2C-scbe-redo.sh <branch> - redo the explicit SCBE rows for one branch with a
# verified registry readback before each authentication, plus re-issue any
# probe certificate that failed in the main pass.
#
# Why: in the main probe pass some set_scbe guestcontrol calls returned nothing
# (guest-agent flakiness under NEM), so the SCBE=1 and SCBE=2 auths ran against
# a stale value. This script only proceeds to the auths when the value is
# confirmed, and records the readback as evidence.
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh
BR="${1:?branch}"
EVID="/opt/adcs-lab/evidence/02-config/2C/${BR}"
KALI='kali@10.0.1.154'; ASKPASS=/tmp/adcs-lab/askpass.sh
ADMIN_SID="${ADMIN_SID:-S-1-5-21-1111111111-2222222222-3333333333-500}"
printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"
RLOG="$EVID/scbe-redo.log"; : > "$RLOG"
log() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*" | tee -a "$RLOG"; }
vm_state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }
wait_guest() { local vm="$1"; local d=$(( $(date +%s) + 900 )); while [ "$(date +%s)" -lt "$d" ]; do "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\cmd.exe' --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 20000 -- /c echo GUEST_READY 2>/dev/null | tr -d '\r' | grep -q GUEST_READY && return 0; sleep 10; done; return 1; }
kali() { SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=20 "$KALI" "export PATH=\$HOME/.local/bin:\$PATH; unset KRB5CCNAME; cd /tmp/2C/$BR; $1" 2>/dev/null; }
gc() { # gc <timeout-ms> <args...>: retry the flaky guest sessions
    local out t="${1:-120000}"; shift
    for i in 1 2 3 4 5; do
        out=$("$VBM" guestcontrol "$DC01_NAME" run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
            --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --wait-stderr --timeout "$t" \
            -- -NoProfile -NonInteractive -ExecutionPolicy Bypass "$@" 2>&1 | tr -d '\r')
        if ! printf '%s' "$out" | grep -q 'Error starting guest session'; then printf '%s\n' "$out"; return 0; fi
        sleep 45
    done
    printf '%s\n' "$out"; return 1
}

for vm in "$DC01_NAME" "$CA01_NAME"; do
    log "$vm: restore $BR"
    "$VBM" snapshot "$vm" restore "$BR" 2>&1 | tr -d '\r' | tail -1
    "$VBM" discardstate "$vm" >/dev/null 2>&1 || true
    "$VBM" modifyvm "$vm" --cpus 1 --paravirtprovider hyperv --large-pages off >/dev/null 2>&1 || true
done
"$VBM" startvm "$DC01_NAME" --type headless >/dev/null 2>&1
wait_guest "$DC01_NAME" || { log "DC01 timeout"; exit 1; }
log "DC01 ready"; sleep 60
"$VBM" startvm "$CA01_NAME" --type headless >/dev/null 2>&1
wait_guest "$CA01_NAME" || { log "CA01 timeout"; exit 1; }
log "CA01 ready"; sleep 30
"$VBM" startvm kali-linux-2025.2 --type headless >/dev/null 2>&1 || true
for i in $(seq 1 40); do kali 'echo KALI_READY' | grep -q KALI_READY && break; sleep 5; done
kali "mkdir -p /tmp/2C/$BR"   # /tmp is tmpfs: a Kali reboot wipes the workdir
kali "cd /tmp/2C/$BR && rm -f warmup*"

# CA warm-up
log "CA warm-up wait"
WARM=0; wd=$(( $(date +%s) + 2400 ))
while [ "$(date +%s)" -lt "$wd" ]; do
    out=$("$VBM" guestcontrol "$CA01_NAME" run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 120000 -- -NoProfile -Command "\$t = (Get-Item 'C:\Windows\System32\CertSrv\CertEnroll\LAB-CA01-CA.crl' -ErrorAction SilentlyContinue).LastWriteTime; certutil -CRL | Out-Null; \$t2 = (Get-Item 'C:\Windows\System32\CertSrv\CertEnroll\LAB-CA01-CA.crl' -ErrorAction SilentlyContinue).LastWriteTime; if (\$t2 -and \$t2 -gt (Get-Date).AddMinutes(-3)) { 'CA_WARM' } else { 'CA_COLD' }" 2>/dev/null | tr -d '\r')
    printf '%s' "$out" | grep -q CA_WARM && { WARM=1; break; }
    sleep 60
done
[ "$WARM" -eq 1 ] && log "CA warm" || log "CA cold after 40 min"

# the branch restore resets C:\lab: re-push the DC-side probe scripts
for f in 2C-20b-kdc-events-full.ps1 2C-21-clear-mapping.ps1 2C-22-set-scbe.ps1; do
    cp "ps/$f" "${LAB_BASE}/staging/$f"
    "$VBM" guestcontrol "$DC01_NAME" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        "${LAB_BASE_WIN}\\staging\\$f" "C:\\lab\\$f" >/dev/null 2>&1 || log "push failed $f"
done

# re-issue missing probe certificates
for pair in "user:User" "esc1:ESC1-SAN" "esc1sid:ESC1-SAN" "esc9:ESC9-NoSecExt" "esc15:ESC15-V1ESS"; do
    n="${pair%%:*}"; tpl="${pair##*:}"
    if ! kali "[ -s $n.pfx ]" ; then
        log "re-issue $n ($tpl)"
        if [ "$n" = "esc1" ]; then
            kali "timeout 150 certipy req -u alice@lab.local -p 'P@ssw0rd-alice' -ca LAB-CA01-CA -dc-ip 10.0.0.10 -target 10.0.0.11 -ns 10.0.0.10 -ldap-scheme ldap -template $tpl -upn administrator@lab.local -out $n > $n-req.txt 2>&1; echo RC=\$? >> $n-req.txt"
        elif [ "$n" = "esc1sid" ]; then
            kali "timeout 150 certipy req -u alice@lab.local -p 'P@ssw0rd-alice' -ca LAB-CA01-CA -dc-ip 10.0.0.10 -target 10.0.0.11 -ns 10.0.0.10 -ldap-scheme ldap -template $tpl -upn administrator@lab.local -sid $ADMIN_SID -out $n > $n-req.txt 2>&1; echo RC=\$? >> $n-req.txt"
        elif [ "$n" = "esc15" ]; then
            kali "timeout 150 certipy req -u alice@lab.local -p 'P@ssw0rd-alice' -ca LAB-CA01-CA -dc-ip 10.0.0.10 -target 10.0.0.11 -ns 10.0.0.10 -ldap-scheme ldap -template $tpl -upn administrator@lab.local -application-policies 1.3.6.1.5.5.7.3.2 -out $n > $n-req.txt 2>&1; echo RC=\$? >> $n-req.txt"
        else
            kali "timeout 150 certipy req -u alice@lab.local -p 'P@ssw0rd-alice' -ca LAB-CA01-CA -dc-ip 10.0.0.10 -target 10.0.0.11 -ns 10.0.0.10 -ldap-scheme ldap -template $tpl -out $n > $n-req.txt 2>&1; echo RC=\$? >> $n-req.txt"
        fi
    fi
done

# delete SCBE and CMM for a clean baseline, verified, then auth the default row
log "clear SCBE and CMM (verified via the export file; the console can be empty)"
okc=0
for t in 1 2 3 4 5; do
    out=$(gc 120000 -Command "& 'C:\lab\2C-21-clear-mapping.ps1' -Tag '$BR-redo-default'")
    printf '%s\n' "$out" | tee -a "$RLOG"
    "$VBM" guestcontrol "$DC01_NAME" copyfrom --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        "C:\\lab\\export\\2C-clear-mapping-$BR-redo-default.txt" "${LAB_BASE_WIN}\\staging\\cm-$BR-redo.txt" >/dev/null 2>&1
    if grep -aq "after_scbe=ABSENT" "${LAB_BASE}/staging/cm-$BR-redo.txt" 2>/dev/null; then okc=1; break; fi
    log "clear attempt $t not confirmed, retrying"; sleep 45
done
[ "$okc" -eq 1 ] && auth3 default || log "clear never confirmed, skipping the default auths"
"$VBM" guestcontrol "$DC01_NAME" copyfrom --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    "C:\lab\export\2C-clear-mapping-$BR-redo-default.txt" "${LAB_BASE_WIN}\staging\cm-$BR-redo.txt" >/dev/null 2>&1 \
    && cp "${LAB_BASE}/staging/cm-$BR-redo.txt" "$EVID/2C-clear-mapping-$BR-redo-default.txt" 2>/dev/null

auth3() { # auth3 <state-label>
    local st="$1"
    for n in esc1 esc1sid esc9; do
        [ -s "/tmp/.k-$BR-$n" ] 2>/dev/null || true
        kali "timeout 120 certipy auth -pfx $n.pfx -dc-ip 10.0.0.10 -ns 10.0.0.10 > $n-auth-$st.txt 2>&1; echo RC=\$? >> $n-auth-$st.txt" && log "$n auth at $st"
    done
    out=$(gc 240000 -Command "& 'C:\lab\2C-20b-kdc-events-full.ps1' -WindowMinutes 5 -Tag '$BR-redo-$st'")
    printf '%s\n' "$out" | tail -2 | tee -a "$RLOG"
    "$VBM" guestcontrol "$DC01_NAME" copyfrom --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        "C:\\lab\\export\\2C-kdc-$BR-redo-$st.txt" "${LAB_BASE_WIN}\\staging\\2C-kdc-$BR-redo-$st.txt" >/dev/null 2>&1 \
        && cp "${LAB_BASE}/staging/2C-kdc-$BR-redo-$st.txt" "$EVID/" 2>/dev/null
}

for v in 1 2; do
    log "set SCBE=$v (verified)"
    ok=0
    for t in 1 2 3 4 5; do
        out=$(gc 120000 -Command "& 'C:\lab\2C-22-set-scbe.ps1' -Value '$v' -Tag '$BR-redo-$v'")
        printf '%s\n' "$out" | tee -a "$RLOG"
        "$VBM" guestcontrol "$DC01_NAME" copyfrom --username "$ADMIN_USER" --password "$ADMIN_PASS" \
            "C:\\lab\\export\\2C-scbe-$BR-redo-$v.txt" "${LAB_BASE_WIN}\\staging\\scbe-$BR-redo-$v.txt" >/dev/null 2>&1
        if grep -aq "after=$v" "${LAB_BASE}/staging/scbe-$BR-redo-$v.txt" 2>/dev/null; then ok=1; break; fi
        log "set SCBE=$v attempt $t not confirmed, retrying"; sleep 45
    done
    [ "$ok" -eq 1 ] || { log "SCBE=$v never confirmed, skipping auths"; continue; }
    "$VBM" guestcontrol "$DC01_NAME" copyfrom --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        "C:\\lab\\export\\2C-scbe-$BR-redo-$v.txt" "${LAB_BASE_WIN}\\staging\\2C-scbe-$BR-redo-$v.txt" >/dev/null 2>&1 \
        && cp "${LAB_BASE}/staging/2C-scbe-$BR-redo-$v.txt" "$EVID/" 2>/dev/null
    sleep 15
    auth3 "$v"
done

log "restore SCBE absent"
gc 120000 -Command "& 'C:\lab\2C-22-set-scbe.ps1' -Value 'absent' -Tag '$BR-redo-absent'" | tail -2 | tee -a "$RLOG"

log "pull Kali evidence"
SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$KALI" "cd /tmp/2C/$BR && tar czf - *-auth-redo.txt *-auth-1.txt *-auth-2.txt *.pfx *-req.txt 2>/dev/null" 2>/dev/null | tar xzf - -C "$EVID" 2>/dev/null

for vm in "$DC01_NAME" "$CA01_NAME"; do "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 60000 -- -NoProfile -Command "Stop-Computer -Force" >/dev/null 2>&1 || true; done
for vm in "$DC01_NAME" "$CA01_NAME"; do d=$(( $(date +%s) + 240 )); while [ "$(date +%s)" -lt "$d" ] && [ "$(vm_state "$vm")" != "poweroff" ]; do sleep 5; done; [ "$(vm_state "$vm")" = "poweroff" ] || "$VBM" controlvm "$vm" poweroff >/dev/null 2>&1; done
"$VBM" controlvm kali-linux-2025.2 acpipowerbutton >/dev/null 2>&1 || true
log "done: $(vm_state "$DC01_NAME")/$(vm_state "$CA01_NAME")"
