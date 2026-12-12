#!/bin/bash
# h1-variants.sh - H1 flag matrix on the running lab (block 9)
# Each cell sets template attributes on DC01 as administrator, requests as
# alice from Kali, and prints the Basic Constraints / Key Usage of the result.
set -uo pipefail
cd "$(dirname "$0")/.."
source ./00-lab-vars.sh

ASKPASS=/tmp/adcs-lab/askpass.sh
ssh_k() { SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR kali@10.0.1.154 "$@" 2>&1; }
dc() {  # dc <args to W3B9-h1-set-template.ps1>
    "$VBM" guestcontrol ESC-DC01 run --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
      --username Administrator --password 'P@ssw0rd' --wait-stdout --wait-stderr --timeout 180000 \
      -- -NoProfile -ExecutionPolicy Bypass -File 'C:\lab\W3B9-h1-set-template.ps1' "$@" 2>&1 | tr -d '\r'
}
cell() {  # cell <label> <template> <extra req args>
    local label="$1" tpl="$2" extra="${3:-}"
    echo "########## $label ##########"
    ssh_k "cd /tmp/h1; export PATH=/home/labuser/cep/bin:\$PATH; cep req -u alice@lab.local -p 'P@ssw0rd-alice' -dc-ip 10.0.0.10 -ns 10.0.0.10 -target 10.0.0.11 -ca LAB-CA01-CA -template '$tpl' $extra -out 'v-$label' 2>&1 | tail -4; echo '--- extensions ---'; openssl pkcs12 -in 'v-$label.pfx' -nokeys -passin pass: 2>/dev/null | openssl x509 -noout -text | sed -n '/X509v3 Basic Constraints/,/Microsoft certificate template/p' | head -14; echo '--- enddate ---'; openssl pkcs12 -in 'v-$label.pfx' -nokeys -passin pass: 2>/dev/null | openssl x509 -noout -enddate"
    echo
}

echo "===== CELL 1: H1-Flags80 flags=0x800 alone ====="
dc -Template H1-Flags80 -Flags 0x800
cell crossca-alone H1-Flags80

echo "===== CELL 2: H1-Flags80 flags=0x880 ====="
dc -Template H1-Flags80 -Flags 0x880
cell ca-plus-cross H1-Flags80

echo "===== CELL 3: ESC1-SAN (schema v1) flags=0x80 ====="
dc -Template ESC1-SAN -Flags 0x80
cell v1-flags80 ESC1-SAN "-subject CN=alice"

echo "===== CELL 4: ESC1-SAN (schema v1) flags=0 ====="
dc -Template ESC1-SAN -Flags 0
cell v1-flags0 ESC1-SAN "-subject CN=alice"

echo "===== restore ESC1-SAN baseline ====="
dc -Template ESC1-SAN -Restore
