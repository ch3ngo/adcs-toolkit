#!/usr/bin/env bash
# 4bc/02-repair-pkinit.sh - CRL + DC crypt32 cache + KDC restart, then a
# PKINIT proof with alice's certificate.
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh
OUT="$EVID/00-health"; mkdir -p "$OUT"
log "CA01: publish CRL"
gc "$CA01_NAME" 180000 -Command "certutil -CRL; 'CRL_RC=' + \$LASTEXITCODE" | tee "$OUT/crl.txt" | tail -4
log "DC01: DC certs in LocalMachine\\My"
gc "$DC01_NAME" 120000 -Command "Get-ChildItem Cert:\LocalMachine\My | ForEach-Object { \$_.Subject + ' | ' + \$_.Thumbprint + ' | ' + (\$_.EnhancedKeyUsageList.ObjectId.Value -join ',') }" | tee "$OUT/dc-certs.txt"
log "DC01: clear crypt32 cache, restart KDC"
gc "$DC01_NAME" 180000 -Command "certutil -urlcache * delete | Out-Null; Restart-Service kdc -Force; Start-Sleep 5; (Get-Service kdc).Status" | tee "$OUT/kdc-restart.txt" | tail -3
log "PKINIT retry"
kali "cd /tmp/r3/4bc && rm -f alice.ccache; KRB5CCNAME=/tmp/r3/4bc/alice.ccache timeout 150 certipy auth -pfx alice-user.pfx -dc-ip 10.0.0.10 -ns 10.0.0.10 > alice-auth2.txt 2>&1; echo RC=\$? >> alice-auth2.txt"
pull_kali_dir /tmp/r3/4bc "$OUT" >/dev/null 2>&1
summary_auth "$OUT/alice-auth2.txt"
log "REPAIR_DONE"
