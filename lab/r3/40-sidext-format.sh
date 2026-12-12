#!/usr/bin/env bash
# Item 40 (encoding half): compare certipy-ext forge's .25.2 encoding with a
# real CA-issued certificate from a patched CA. Offline, no lab needed.
set -uo pipefail
BASE="/opt/adcs-lab"
OUT="$BASE/evidence/05-retests/r3/40"; mkdir -p "$OUT"
REAL="$BASE/evidence/02-config/2C/patched-0707/alice.pfx"
FORGED="$BASE/evidence/05-retests/r3/70/kali/extonly.pfx"
cd "$BASE"
for pair in "real:$REAL" "forged:$FORGED"; do
    n="${pair%%:*}"; f="${pair##*:}"
    [ -f "$f" ] || { echo "missing $f" > "$OUT/$n.txt"; continue; }
    PYTHONPATH=tools python3 -m sidext decode "$f" > "$OUT/$n.txt" 2>&1
done
{
  echo "item40 sidext: real patched-CA cert vs certipy-ext forged ext-only cert"
  echo "date=$(date '+%d/%m/%Y %H:%M:%S')"
  echo "--- real ($REAL) ---"; cat "$OUT/real.txt"
  echo "--- forged ($FORGED) ---"; cat "$OUT/forged.txt"
  echo "--- compare (expected: different SID string, same ASN.1 shape) ---"
  PYTHONPATH=tools python3 -m sidext compare "$REAL" "$FORGED" 2>&1 || true
} > "$OUT/summary.txt"
cat "$OUT/summary.txt"
echo "RESULT: ITEM40_ENCODING_DONE"
