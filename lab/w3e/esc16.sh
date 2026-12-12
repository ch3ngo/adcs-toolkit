#!/usr/bin/env bash
# esc16.sh - Wave 3 block 5, ESC16 baseline on the unpatched CA (20348.587).
# The CA never adds the SID security extension on this build, so the toggle can
# only be shown to change the CA configuration, not the certificate. The script
# proves that, and records the registry state and the issued extensions.
set -uo pipefail
cd "$(dirname "$0")/.."
source ./00-lab-vars.sh
source ./w3e/lib.sh
EVID=../evidence/03-attacks/esc16
mkdir -p "$EVID"
LOG="$EVID/esc16-run.log"
say() { printf '\n[%s] ==== %s ====\n' "$(date '+%H:%M:%S')" "$*" | tee -a "$LOG"; }

ca_toggle() {  # ca_toggle -On|-Off
    "$VBM" guestcontrol ESC-CA01 run \
        --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
        --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --wait-stderr --timeout 300000 \
        -- -NoProfile -Command "& 'C:\lab\esc16-disable-sidext.ps1' $1" 2>&1 | tr -d '\r'
}

ca_reg() {
    "$VBM" guestcontrol ESC-CA01 run --exe 'C:\Windows\System32\certutil.exe' \
        --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 120000 \
        -- -getreg 'policy\DisableExtensionList' 2>&1 | tr -d '\r'
}

# the toggle lives in lab/toggles/
cp toggles/esc16-disable-sidext.ps1 "$STAGING_LINUX/esc16-disable-sidext.ps1"
for try in 1 2 3; do
    "$VBM" guestcontrol ESC-CA01 copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        "${STAGING_WIN}\\esc16-disable-sidext.ps1" 'C:\lab\esc16-disable-sidext.ps1' >/dev/null 2>&1 && break
    sleep 3
done

say "0. baseline: DisableExtensionList and a User certificate as alice"
ca_reg | tee -a "$LOG"
ssh_kali "export PATH=\$HOME/.local/bin:\$PATH; cd /tmp && rm -f esc16-base*; certipy req -u alice@lab.local -p 'P@ssw0rd-alice' \
  -dc-ip 10.0.0.10 -ns 10.0.0.10 -target ca01.lab.local -ca LAB-CA01-CA -template User -out esc16-base" | tee -a "$LOG"
ssh_kali "openssl pkcs12 -in /tmp/esc16-base.pfx -passin pass: -nokeys -legacy 2>/dev/null | openssl x509 -noout -text | grep -E '1\.3\.6\.1\.4\.1\.311\.25\.2|X509v3 Subject Alternative Name|Subject:' " | tee -a "$LOG"

say "1. toggle ON (DisableExtensionList += 1.3.6.1.4.1.311.25.2)"
ca_toggle -On | tee -a "$LOG"
ca_reg | tee -a "$LOG"

say "2. issue a new User certificate with the OID disabled"
ssh_kali "export PATH=\$HOME/.local/bin:\$PATH; cd /tmp && rm -f esc16-on*; certipy req -u alice@lab.local -p 'P@ssw0rd-alice' \
  -dc-ip 10.0.0.10 -ns 10.0.0.10 -target ca01.lab.local -ca LAB-CA01-CA -template User -out esc16-on" | tee -a "$LOG"
ssh_kali "openssl pkcs12 -in /tmp/esc16-on.pfx -passin pass: -nokeys -legacy 2>/dev/null | openssl x509 -noout -text | grep -E '1\.3\.6\.1\.4\.1\.311\.25\.2|X509v3 Subject Alternative Name|Subject:' " | tee -a "$LOG"
ssh_kali "export PATH=\$HOME/.local/bin:\$PATH; cd /tmp && certipy auth -pfx esc16-on.pfx -dc-ip 10.0.0.10 -ns 10.0.0.10 2>&1 | tail -6" | tee -a "$LOG"

say "3. toggle OFF and confirm the list is back to empty"
ca_toggle -Off | tee -a "$LOG"
ca_reg | tee -a "$LOG"
echo "RESULT: ESC16_RUN_DONE" | tee -a "$LOG"
