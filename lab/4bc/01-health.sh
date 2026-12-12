#!/usr/bin/env bash
# 4bc/01-health.sh - post-restore health check and CA warm-up on esc-full.
# Kali-side outputs go to /tmp/r3/4bc and are pulled at the end.
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh
OUT="$EVID/00-health"; mkdir -p "$OUT"
guard_branch esc-full "$DC01_NAME"
log "dcdiag"
gc "$DC01_NAME" 120000 -Command "dcdiag /test:services /q; 'DCDIAG_RC=' + \$LASTEXITCODE" | tee "$OUT/dcdiag.txt" | tail -5
log "certutil ping CA01"
gc "$CA01_NAME" 120000 -Command "certutil -ping; 'PING_RC=' + \$LASTEXITCODE" | tee "$OUT/ca-ping.txt" | tail -4
log "alice User request x2 (CA warm-up) + PKINIT"
kali "mkdir -p /tmp/r3/4bc && cd /tmp/r3/4bc && rm -f warm*; \
  for i in 1 2 3 4 5; do timeout 120 certipy req -u alice@lab.local -p 'P@ssw0rd-alice' -ca LAB-CA01-CA -dc-ip 10.0.0.10 -ns 10.0.0.10 -target 10.0.0.11 -template User -out warm\$i > warm\$i-req.txt 2>&1; echo \"RC=\$? \$i\" >> warm\$i-req.txt; grep -q 'Got certificate' warm\$i-req.txt && break; done; \
  cp warm\$i.pfx alice-user.pfx 2>/dev/null; \
  KRB5CCNAME=/tmp/r3/4bc/alice.ccache timeout 150 certipy auth -pfx alice-user.pfx -dc-ip 10.0.0.10 -ns 10.0.0.10 > alice-auth.txt 2>&1; echo RC=\$? >> alice-auth.txt; \
  timeout 180 certipy find -u alice@lab.local -p 'P@ssw0rd-alice' -dc-ip 10.0.0.10 -ns 10.0.0.10 -stdout > find-alice.txt 2>&1; echo RC=\$? >> find-alice.txt"
pull_kali_dir /tmp/r3/4bc "$OUT" >/dev/null 2>&1
summary_auth "$OUT/alice-auth.txt"
grep -aE "Got certificate|Request ID" "$OUT"/warm*-req.txt 2>/dev/null | tail -5
grep -aE "ESC[0-9]+ +:" "$OUT/find-alice.txt" 2>/dev/null | head -14
tail -2 "$OUT/find-alice.txt"
log "HEALTH_DONE"
