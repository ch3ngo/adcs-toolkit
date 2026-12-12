#!/usr/bin/env bash
# prun.sh - run a local .ps1 on a guest through a generated .bat, with an
# explicit output name and retries (the guest agent intermittently refuses to
# start a session, and guestcontrol's own stdout is unreliable).
#   ./w3b12/prun.sh ESC-DC01 w3b12/ps/x.ps1 out-tag -Tag foo -Last 8
set -uo pipefail
cd "$(dirname "$0")/.."
source ./00-lab-vars.sh
VM="${1:?vm}"; PSFILE="${2:?ps1}"; TAG="${3:?tag}"; shift 3
BASE="$(basename "$PSFILE")"
mkdir -p "$STAGING_LINUX"
cp "$PSFILE" "$STAGING_LINUX/$BASE"
QARGS=""
for a in "$@"; do QARGS="$QARGS $a"; done
BAT="prun-$TAG.bat"
printf '@echo off\r\nif not exist C:\\lab\\out mkdir C:\\lab\\out\r\npowershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\%s%s > C:\\lab\\out\\%s.txt 2>&1\r\necho EXIT=%%ERRORLEVEL%%\r\n' \
    "$BASE" "$QARGS" "$TAG" > "$STAGING_LINUX/$BAT"

"$VBM" guestcontrol "$VM" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    "${STAGING_WIN}\\$BASE" "C:\\lab\\$BASE" >/dev/null 2>&1
"$VBM" guestcontrol "$VM" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    "${STAGING_WIN}\\$BAT" "C:\\lab\\$BAT" >/dev/null 2>&1

for attempt in 1 2 3 4 5; do
  "$VBM" guestcontrol "$VM" run --exe 'C:\Windows\System32\cmd.exe' \
    --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 600000 \
    -- /c "C:\\lab\\$BAT" 2>&1 | tr -d '\r' | grep -E 'EXIT=' || true
  rm -f "$STAGING_LINUX/$TAG.txt"
  "$VBM" guestcontrol "$VM" copyfrom --username "$ADMIN_USER" --password "$ADMIN_PASS" \
      "C:\\lab\\out\\$TAG.txt" "${STAGING_WIN}\\$TAG.txt" >/dev/null 2>&1
  if [ -f "$STAGING_LINUX/$TAG.txt" ]; then cat "$STAGING_LINUX/$TAG.txt"; exit 0; fi
  sleep 6
done
echo "[prun] no output file after 5 attempts"
exit 1
