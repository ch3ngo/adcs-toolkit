#!/usr/bin/env bash
# 01-health.sh <branch> - post-restore health and CA warm-up.
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh
BRANCH="${1:?branch}"
OUT="$EVID/00-health-${BRANCH//\//_}"; mkdir -p "$OUT"
guard_branch "$BRANCH" "$DC01_NAME"
log "dcdiag"
gc2 "$DC01_NAME" 180000 "dcdiag /test:services /q; 'DCDIAG_RC=' + \$LASTEXITCODE" | tee "$OUT/dcdiag.txt" | tail -4
log "certutil ping CA01"
gc2 "$CA01_NAME" 120000 "certutil -ping; 'PING_RC=' + \$LASTEXITCODE" | tee "$OUT/ca-ping.txt" | tail -3
log "alice User request warm-up + PKINIT"
kw "for i in 1 2 3 4 5; do timeout 150 certipy req -u alice@lab.local -p 'P@ssw0rd-alice' -ca LAB-CA01-CA -dc-ip 10.0.0.10 -ns 10.0.0.10 -target 10.0.0.11 -template User -out warm\$i > warm\$i-req.txt 2>&1; grep -q 'Got certificate' warm\$i-req.txt && break; done; \
  cp warm\$i.pfx alice-user.pfx 2>/dev/null; \
  KRB5CCNAME=/tmp/pfin/alice.ccache timeout 180 certipy auth -pfx alice-user.pfx -dc-ip 10.0.0.10 -ns 10.0.0.10 > alice-auth.txt 2>&1; echo RC=\$? >> alice-auth.txt; \
  timeout 180 certipy find -u alice@lab.local -p 'P@ssw0rd-alice' -dc-ip 10.0.0.10 -ns 10.0.0.10 -stdout > find-alice.txt 2>&1" >/dev/null
pull_kali_pfin "$OUT/kali"
show_auth "$OUT/kali/alice-auth.txt"
grep -aE "Got certificate|Request ID" "$OUT"/kali/warm*-req.txt 2>/dev/null | tail -4
grep -aE "ESC[0-9]+ +:" "$OUT/kali/find-alice.txt" 2>/dev/null | head -14
log "HEALTH_DONE $BRANCH"
