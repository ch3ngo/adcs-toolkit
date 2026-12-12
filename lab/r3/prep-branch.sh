#!/usr/bin/env bash
# prep-branch.sh <branch> - restore DC01 + CA01 to a branch, boot one at a
# time, repair the CA machine account if needed, republish the CRL, purge the
# DC cache, restart the KDC, then wait for a PROVEN warm CA (fresh CRL plus an
# issued User certificate that actually carries the .25.2 SID extension).
#
# Unlike 2C-fix-pkinit.sh this leaves the VMs running. SRV01 is not started
# unless R3_BOOT_SRV=1 (items 17/33 need it).
set -uo pipefail
cd "$(dirname "$0")/.."
source ./00-lab-vars.sh

BR="${1:?branch}"
EVID="/opt/adcs-lab/evidence/05-retests/r3/_prep"
mkdir -p "$EVID"
KALI='kali@10.0.1.154'
ASKPASS=/tmp/adcs-lab/askpass.sh
printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"
LOG="$EVID/prep-$BR.log"; : > "$LOG"
log() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*" | tee -a "$LOG"; }
vm_state() { "$VBM" showvminfo "$1" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }
kali() { SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=20 \
    "$KALI" "export PATH=\$HOME/.local/bin:\$HOME/cep/bin:\$PATH; unset KRB5CCNAME; $1" 2>/dev/null; }
gc() { # gc <vm> <timeout-ms> <ps-args...>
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
wait_guest() { local vm="$1" d=$(( $(date +%s) + 1200 )); while [ "$(date +%s)" -lt "$d" ]; do
    "$VBM" guestcontrol "$vm" run --exe 'C:\Windows\System32\cmd.exe' --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 20000 -- /c echo GUEST_READY 2>/dev/null | tr -d '\r' | grep -q GUEST_READY && return 0; sleep 10; done; return 1; }
push() { local vm="$1" f="$2"; cp "$f" "${LAB_BASE}/staging/$(basename "$f")"; "$VBM" guestcontrol "$vm" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" "${LAB_BASE_WIN}\\staging\\$(basename "$f")" "C:\\lab\\$(basename "$f")" >/dev/null 2>&1; }
pull() { local vm="$1" src="$2" dst="$3"; "$VBM" guestcontrol "$vm" copyfrom --username "$ADMIN_USER" --password "$ADMIN_PASS" "$src" "${LAB_BASE_WIN}\\staging\\$(basename "$dst")" >/dev/null 2>&1 && cp "${LAB_BASE}/staging/$(basename "$dst")" "$dst"; }

# --- restore ---
for vm in "$DC01_NAME" "$CA01_NAME"; do
    st=$(vm_state "$vm")
    if [ "$st" != "poweroff" ]; then log "$vm state=$st, powering off"; "$VBM" controlvm "$vm" poweroff >/dev/null 2>&1; sleep 4; fi
    log "$vm restore $BR"
    "$VBM" snapshot "$vm" restore "$BR" 2>&1 | tr -d '\r' | tail -1 | tee -a "$LOG"
    "$VBM" discardstate "$vm" >/dev/null 2>&1 || true
    # A restore also restores the VM's own settings: re-apply the NEM tuning.
    "$VBM" modifyvm "$vm" --cpus 1 --paravirtprovider hyperv --large-pages off >/dev/null 2>&1 || true
done

# --- boot one at a time ---
"$VBM" startvm "$DC01_NAME" --type headless >/dev/null 2>&1
wait_guest "$DC01_NAME" || { log "DC01 guest timeout"; exit 1; }
log "DC01 ready"; sleep 45
"$VBM" startvm "$CA01_NAME" --type headless >/dev/null 2>&1
wait_guest "$CA01_NAME" || { log "CA01 guest timeout"; exit 1; }
log "CA01 ready"; sleep 20
if [ "${R3_BOOT_SRV:-0}" = "1" ]; then
    "$VBM" snapshot "$SRV01_NAME" restore "${SNAP_SRV:-esc-full-rsat}" >/dev/null 2>&1
    "$VBM" discardstate "$SRV01_NAME" >/dev/null 2>&1 || true
    "$VBM" startvm "$SRV01_NAME" --type headless >/dev/null 2>&1
    wait_guest "$SRV01_NAME" && log "SRV01 ready" || log "SRV01 guest timeout"
fi
for i in $(seq 1 40); do kali 'echo KALI_READY' | grep -q KALI_READY && break; sleep 5; done
log "Kali ready"

# --- helper scripts ---
for f in ps/2C-20b-kdc-events-full.ps1 ps/2C-21-clear-mapping.ps1 ps/2C-22-set-scbe.ps1 \
         w3b12/ps/w3b12-03-dc01-kdc-refresh.ps1; do
    push "$DC01_NAME" "$f" 2>/dev/null || true
done
push "$CA01_NAME" w3b12/ps/w3b12-02-ca01-crl.ps1 2>/dev/null || true

# --- CA machine account health ---
log "CA01 secure channel check"
out=$(gc "$CA01_NAME" 120000 -Command "nltest /sc_verify:lab.local")
printf '%s\n' "$out" | tail -6 | tee "$EVID/$BR-securechannel.txt"
if printf '%s' "$out" | grep -qE '1311|ERROR_NO_LOGON_SERVERS|failed'; then
    log "CA01 secure channel broken, resetting machine password"
    gc "$CA01_NAME" 120000 -Command "\$c=New-Object System.Management.Automation.PSCredential('LAB\\Administrator',(ConvertTo-SecureString 'P@ssw0rd' -AsPlainText -Force)); Reset-ComputerMachinePassword -Credential \$c -Server DC01.lab.local; 'RESET_RC='+\$?" | tail -3 | tee -a "$EVID/$BR-securechannel.txt"
    gc "$CA01_NAME" 60000 -Command "Restart-Computer -Force" >/dev/null 2>&1
    sleep 20
    for i in $(seq 1 60); do [ "$(vm_state "$CA01_NAME")" = "running" ] && wait_guest "$CA01_NAME" && break; sleep 10; done
    wait_guest "$CA01_NAME" || { log "CA01 did not come back"; exit 1; }
    log "CA01 back after reset"
fi

# --- CRL + DC cache + KDC ---
log "CA01 CRL republish"
gc "$CA01_NAME" 180000 -Command "& 'C:\lab\w3b12-02-ca01-crl.ps1'" | tail -12 | tee "$EVID/$BR-crl.txt"
log "DC01 cache purge + KDC restart"
gc "$DC01_NAME" 180000 -Command "& 'C:\lab\w3b12-03-dc01-kdc-refresh.ps1'" | tail -10 | tee "$EVID/$BR-kdc-refresh.txt"

# --- warm-up: fresh CRL then a User cert that carries the SID extension ---
log "CA warm-up: waiting for fresh CRL (max 40 min)"
kali "mkdir -p /tmp/r3/$BR && rm -f /tmp/r3/$BR/warm*"
WARM=0; wd=$(( $(date +%s) + 2400 ))
while [ "$(date +%s)" -lt "$wd" ]; do
    out=$(gc "$CA01_NAME" 120000 -Command "\$t=(Get-Item 'C:\Windows\System32\CertSrv\CertEnroll\LAB-CA01-CA.crl' -ErrorAction SilentlyContinue).LastWriteTime; certutil -CRL | Out-Null; \$t2=(Get-Item 'C:\Windows\System32\CertSrv\CertEnroll\LAB-CA01-CA.crl' -ErrorAction SilentlyContinue).LastWriteTime; if (\$t2 -and \$t2 -gt (Get-Date).AddMinutes(-3)) {'CA_WARM'} else {'CA_COLD'}")
    printf '%s' "$out" | grep -q CA_WARM && { WARM=1; break; }
    sleep 60
done
log "crl warm=$WARM"

log "CA warm-up: User cert SID extension probe (max 40 min)"
SIDWARM=0; wd=$(( $(date +%s) + 2400 ))
while [ "$(date +%s)" -lt "$wd" ]; do
    kali "cd /tmp/r3/$BR && timeout 150 certipy req -u alice@lab.local -p 'P@ssw0rd-alice' -ca LAB-CA01-CA -dc-ip 10.0.0.10 -target 10.0.0.11 -ns 10.0.0.10 -template User -out warm > warm-req.txt 2>&1; echo RC=\$? >> warm-req.txt; certipy cert -pfx warm.pfx -nokey -out warm.pem >/dev/null 2>&1; openssl x509 -in warm.pem -outform DER 2>/dev/null | xxd -p | tr -d '\n' | grep -o 06092b0601040182371902 | head -1 > warm-sid.txt; test -s warm-sid.txt && echo SID_PRESENT || echo SID_ABSENT"
    if kali "test -s /tmp/r3/$BR/warm-sid.txt" >/dev/null 2>&1; then SIDWARM=1; break; fi
    sleep 60
done
log "sid warm=$SIDWARM"
kali "cd /tmp/r3/$BR && cat warm-sid.txt 2>/dev/null; grep -aE 'Request ID|Got certificate|Successfully|error' warm-req.txt 2>/dev/null | head -6"

# --- health snapshot ---
log "collecting health"
gc "$DC01_NAME" 180000 -Command "
\$u=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion');
'DC01_UBR='+\$u.UBR;
'kdcsvc='+(Get-Item C:\Windows\System32\kdcsvc.dll).VersionInfo.FileVersion;
foreach(\$p in @(@{p='HKLM:\SYSTEM\CurrentControlSet\Services\Kdc';n='StrongCertificateBindingEnforcement'},@{p='HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel';n='CertificateMappingMethods'})){\$v=(Get-ItemProperty \$p.p -Name \$p.n -ErrorAction SilentlyContinue).(\$p.n); if(\$null -eq \$v){\$p.n+'=ABSENT'}else{\$p.n+'='+\$v}};
'kdc_status='+(Get-Service Kdc).Status
" | tee "$EVID/$BR-dc-health.txt"
gc "$CA01_NAME" 180000 -Command "
\$u=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion');
'CA01_UBR='+\$u.UBR;
'certsrv='+(Get-Item C:\Windows\System32\certsrv.exe).VersionInfo.FileVersion;
\$cfg='HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration';
\$ca=Get-ChildItem \$cfg | Where-Object {\$_.PSChildName -ne 'Configuration'} | Select-Object -First 1;
'CA='+\$ca.PSChildName;
foreach(\$loc in @('policy','CA')){\$v=(Get-ItemProperty (Join-Path \$ca.PSPath \$loc) -Name 'EditFlags' -ErrorAction SilentlyContinue).EditFlags; \$loc+'\\EditFlags='+\$(if(\$null -eq \$v){'ABSENT'}else{'0x'+('{0:X}' -f [int]\$v)})};
foreach(\$m in @(Get-ChildItem (Join-Path \$ca.PSPath 'PolicyModules'))){\$v=(Get-ItemProperty \$m.PSPath -Name 'DisableExtensionList' -ErrorAction SilentlyContinue).DisableExtensionList; 'module='+\$m.PSChildName+' DisableExtensionList='+\$(if(\$null -eq \$v){'ABSENT'}else{(\$v -join ';')})};
'certsrv_status='+(Get-Service CertSvc).Status
" | tee "$EVID/$BR-ca-health.txt"

log "prep done branch=$BR sid_warm=$SIDWARM"
echo "RESULT: R3_PREP_DONE branch=$BR sid_warm=$SIDWARM"
