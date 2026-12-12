#!/usr/bin/env bash
# Item 71: the 707 CMM interaction control. Same SAN-only ESC1 certificate,
# SCBE=2, and CertificateMappingMethods 0x18 / absent / 0x1F, plus the
# extension-bearing esc1sid certificate as the positive control.
set -uo pipefail
BR="${BR:-patched-3932}"
. "$(dirname "$0")/lib.sh"
OUT="$EVID/71-$BR"; mkdir -p "$OUT"; cd "$LAB"
r3_push_ps
: > "$OUT/run.log"

req_retry() { local out="$1"; shift; for i in 1 2 3; do req_user "$out" "$@"; kali "grep -q 'Successfully requested certificate' $out-req.txt" >/dev/null 2>&1 && return 0; sleep 75; done; return 1; }

log "$BR: issue the esc1 (SAN-only) and esc1sid (extension) certificates once"
req_retry esc1 -upn administrator@lab.local
req_retry esc1sid -upn administrator@lab.local -sid "$ADMIN_SID"
for n in esc1 esc1sid; do cert_inspect "$n"; kali "cat $n-carrier.txt" | tee -a "$OUT/run.log"; done

for cmm in 0x18 absent 0x1F; do
    tag="cmm-$cmm"
    log "$BR: SCBE=2 CMM=$cmm"
    set_dc 2 "$cmm" "71-$BR-$tag" | tee -a "$OUT/run.log"
    grep -aE 'after_scbe|after_cmm' "$OUT/state-dc-71-$BR-$tag.txt" | tee -a "$OUT/run.log"
    auth_pfx esc1.pfx "esc1-admin-$tag" -username administrator -domain lab.local
    auth_pfx esc1sid.pfx "esc1sid-admin-$tag" -username administrator -domain lab.local
    kdc_events "71-$BR-$tag" 6
done
set_dc 2 0x18 "71-$BR-restore" >/dev/null 2>&1

{
  echo "item71 CMM control, branch=$BR, date=$(date '+%d/%m/%Y %H:%M:%S')"
  echo "--- carriers ---"; cat "$OUT/kali/esc1-carrier.txt" "$OUT/kali/esc1sid-carrier.txt" 2>/dev/null
  for cmm in 0x18 absent 0x1F; do
    echo "--- CMM $cmm ---"
    echo "state:"; grep -aE 'after_scbe|after_cmm' "$OUT/state-dc-71-$BR-cmm-$cmm.txt" 2>/dev/null
    echo "esc1 (SAN only):"; summary_auth "$OUT/kali/esc1-admin-cmm-$cmm.txt"
    echo "esc1sid (extension):"; summary_auth "$OUT/kali/esc1sid-admin-cmm-$cmm.txt"
  done
} > "$OUT/summary.txt"
cat "$OUT/summary.txt"
echo "RESULT: ITEM71_DONE"
