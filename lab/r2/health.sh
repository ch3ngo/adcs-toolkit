#!/usr/bin/env bash
# health.sh - post-restore health check for the R2 block.
set -uo pipefail
cd "$(dirname "$0")/.."
source ./00-lab-vars.sh
E=/opt/adcs-lab/evidence/05-retests/r2
mkdir -p "$E"
LOG="$E/00-health.txt"
ASKPASS=/tmp/adcs-lab/askpass.sh
printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"
kali() { SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=20 kali@10.0.1.154 \
  "export PATH=\$HOME/.local/bin:\$PATH; unset KRB5CCNAME; $1" 2>&1; }
g() { "$VBM" guestcontrol "$1" run --exe 'C:\Windows\System32\cmd.exe' --username "$ADMIN_USER" \
  --password "$ADMIN_PASS" --wait-stdout --timeout 180000 -- /c "$2" 2>&1 | tr -d '\r'; }

{
echo "=== R2 health $(date -u '+%d/%m/%Y %H:%M:%S UTC') ==="
echo "--- DC01: dcdiag services ---"
g ESC-DC01 'dcdiag /test:services /q & echo DCDIAG_RC=%ERRORLEVEL%' | tail -15
echo "--- DC01: time / build / KDC / NTAuth local count ---"
g ESC-DC01 'powershell -NoProfile -Command "(Get-Date).ToString(\"o\"); (Get-ItemProperty \"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\").UBR; (Get-Service kdc).Status; (Get-ChildItem \"HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuth\Certificates\").Count"' | tail -8
echo "--- CA01: certutil ping / CRL / templates ---"
g ESC-CA01 'certutil -ping & certutil -CRL & certutil -CATemplates | find /c /v "" & echo CA_RC=%ERRORLEVEL%' | tail -14
echo "--- SRV01: secure channel ---"
g ESC-SRV01 'nltest /sc_query:lab.local & echo NLTEST_RC=%ERRORLEVEL%' | tail -6
echo "--- Kali: time ---"
kali 'date -u; date'
} 2>&1 | tee "$LOG"
