#!/usr/bin/env bash
# Item 71 follow-up: retry the 707 CMM 0x18 cell that returned a transport
# reset in the main run, using the esc1/esc1sid certificates already issued.
set -uo pipefail
BR=patched-0707
. "$(dirname "$0")/lib.sh"
OUT="$EVID/71b-patched-0707"; mkdir -p "$OUT"; cd "$LAB"
guard_branch "$BR"
set_dc 2 0x18 71c-707-0x18 | tail -6 | tee -a "$OUT/run.log"
for n in esc1 esc1sid; do
    auth_pfx "$n.pfx" "$n-admin-cmm-0x18-retry" -username administrator -domain lab.local
done
kdc_events 71c-707-0x18 6
pull_kali_dir "/tmp/r3/$BR" "$OUT/kali-retry"
{
  echo "item71 707 CMM 0x18 retry, $(date '+%d/%m/%Y %H:%M:%S')"
  grep -aE 'after_scbe|after_cmm' "$OUT/state-dc-71c-707-0x18.txt" 2>/dev/null
  for n in esc1 esc1sid; do echo "[$n]"; summary_auth "$OUT/kali-retry/$n-admin-cmm-0x18-retry.txt"; done
} > "$OUT/retry-0x18-summary.txt"
cat "$OUT/retry-0x18-summary.txt"
echo "RESULT: ITEM71_RETRY_DONE"
