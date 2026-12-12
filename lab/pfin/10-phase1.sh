#!/usr/bin/env bash
# 10-phase1.sh - esc-full phase: row 35 (587 half) and row 30 (587 half).
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh

OUT="$EVID/35-587"; mkdir -p "$OUT"
guard_branch esc-full "$DC01_NAME"
r3_push_ps
kput "$LAB/pfin/kali/35-587.sh" 35-587.sh
kput "$LAB/w3e/esc14.py" esc14.py

log "row 35 on 587"
kw "bash /tmp/pfin/35-587.sh" 2>&1 | tee "$OUT/run.txt" | tail -20
pull_kali_pfin "$OUT/kali"

OUT="$EVID/30-587"; mkdir -p "$OUT"
log "row 30 on 587"
kw "bash /tmp/pfin/30-587.sh" 2>&1 | tee "$OUT/run.txt" | tail -30
pull_kali_pfin "$OUT/kali"
log "PHASE1_DONE"
