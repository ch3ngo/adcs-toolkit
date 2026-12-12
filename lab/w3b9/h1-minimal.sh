#!/usr/bin/env bash
# h1-minimal.sh - H1 minimal-write matrix on H1-Generic (fresh copy of User,
# only an ESC4 WriteProperty ACE for alice). Runs from lab/.
#   ./w3b9/h1-minimal.sh <cell> [cell...]
set -uo pipefail
cd "$(dirname "$0")/.."
source ./00-lab-vars.sh
EV="../evidence/04-hypotheses/h1/minimal"
mkdir -p "$EV"
ASKPASS=/tmp/adcs-lab/askpass.sh
[ -x "$ASKPASS" ] || { printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"; }
ssh_k() { SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR kali@10.0.1.154 "$@" 2>&1; }
tpl() { ./w3e/gc.sh ESC-DC01 w3b9/ps/h1-01-template.ps1 -Template H1-Generic "$@" 2>&1; }
reqcell() {  # reqcell <label>
    local label="$1"
    ssh_k "cd /tmp/h1b && export PATH=/home/labuser/cep/bin:\$PATH && cep req -u alice@lab.local -p 'P@ssw0rd-alice' -dc-ip 10.0.0.10 -ns 10.0.0.10 -target 10.0.0.11 -ca LAB-CA01-CA -template H1-Generic -out 'c-$label' 2>&1 | tail -3; echo '--- fields ---'; openssl pkcs12 -in 'c-$label.pfx' -nokeys -passin pass: 2>/dev/null | openssl x509 -noout -text | grep -E 'Basic Constraints|CA:|Key Usage|Certificate Sign|CRL Sign|Extended Key Usage|TLS Web|Any Purpose|E-mail|Smartcard|Certificate Policies|Authority Information|CRL Distribution|Subject Alternative' | head -20; echo '--- enddate ---'; openssl pkcs12 -in 'c-$label.pfx' -nokeys -passin pass: 2>/dev/null | openssl x509 -noout -enddate"
}

for cell in "$@"; do
    echo "########## $cell ##########"
    case "$cell" in
      c0-baseline)
        tpl -NoWrite -DumpAll > "$EV/$cell-attrs.txt"
        reqcell "$cell" > "$EV/$cell-request.txt"
        ;;
      c1-flags80-only)
        tpl -Flags 0x102BA > "$EV/$cell-attrs.txt"
        reqcell "$cell" > "$EV/$cell-request.txt"
        ;;
      c2-flags80-ku)
        tpl -Flags 0x102BA -KeyUsage '86 00' > "$EV/$cell-attrs.txt"
        reqcell "$cell" > "$EV/$cell-request.txt"
        ;;
      c3-flags80-ku-depth)
        tpl -Flags 0x102BA -KeyUsage '86 00' -Depth -1 > "$EV/$cell-attrs.txt"
        reqcell "$cell" > "$EV/$cell-request.txt"
        ;;
      c4-crossca-ku)
        tpl -Flags 0x10A3A -KeyUsage '86 00' -Depth 0 > "$EV/$cell-attrs.txt"
        reqcell "$cell" > "$EV/$cell-request.txt"
        ;;
      c5-anypurpose)
        tpl -Flags 0x102BA -KeyUsage '86 00' -Depth 0 -EkuOid 2.5.29.37.0 > "$EV/$cell-attrs.txt"
        reqcell "$cell" > "$EV/$cell-request.txt"
        ;;
      c6-clear-eku)
        tpl -Flags 0x102BA -KeyUsage '86 00' -Depth 0 -ClearEku > "$EV/$cell-attrs.txt"
        reqcell "$cell" > "$EV/$cell-request.txt"
        ;;
      c7-negative)
        tpl -Flags 0x1023A -KeyUsage 'A0 00' -Depth 0 > "$EV/$cell-attrs.txt"
        reqcell "$cell" > "$EV/$cell-request.txt"
        ;;
      restore)
        tpl -Flags 0x1023A -KeyUsage 'A0 00' -Depth 0 -EkuOid 1.3.6.1.5.5.7.3.2 -DumpAll > "$EV/restore-attrs.txt"
        ;;
      *) echo "unknown cell $cell";;
    esac
    echo "--- $cell attrs:"; sed -n '1,8p' "$EV/$cell-attrs.txt" 2>/dev/null
    case "$cell" in restore) ;; *) echo "--- $cell request:"; sed -n '1,16p' "$EV/$cell-request.txt" 2>/dev/null;; esac
done
