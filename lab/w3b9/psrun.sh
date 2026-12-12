#!/usr/bin/env bash
# psrun.sh - copy a local ps1/vbs to a guest (replacing any old copy), run it
# through a generated .bat that redirects stdout+stderr to a guest file, then
# copy that file back and print it. Avoids the intermittent lost-stdout
# behaviour of guestcontrol.
#   ./w3b9/psrun.sh ESC-DC01 w3b9/ps/foo.ps1 -Arg value
set -uo pipefail
cd "$(dirname "$0")/.."          # lab/
source ./00-lab-vars.sh
VM="${1:?vm}"; PSFILE="${2:?ps1}"; shift 2
BASE="$(basename "$PSFILE")"
EXT="${BASE##*.}"
STAMP=$(date +%Y%m%d-%H%M%S)
OUT="w3b9-${STAMP}-${BASE%.*}.txt"
BAT="w3b9-${STAMP}-run.bat"
mkdir -p "$STAGING_LINUX"
cp "$PSFILE" "$STAGING_LINUX/$BASE"
"$VBM" guestcontrol "$VM" rm --username "$ADMIN_USER" --password "$ADMIN_PASS" "C:\\lab\\$BASE" >/dev/null 2>&1 || true
"$VBM" guestcontrol "$VM" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    "${STAGING_WIN}\\$BASE" "C:\\lab\\$BASE" >/dev/null 2>&1

QARGS=""
for a in "$@"; do QARGS="$QARGS \"${a//\"/\\\"}\""; done
if [ "$EXT" = "vbs" ]; then
    INNER="cscript //nologo C:\\lab\\$BASE$QARGS"
else
    INNER="powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\$BASE$QARGS"
fi
printf '@echo off\r\nif not exist C:\\lab\\out mkdir C:\\lab\\out\r\n%s > C:\\lab\\out\\%s 2>&1\r\necho EXIT=%%ERRORLEVEL%%\r\n' "$INNER" "$OUT" > "$STAGING_LINUX/$BAT"
"$VBM" guestcontrol "$VM" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    "${STAGING_WIN}\\$BAT" "C:\\lab\\$BAT" >/dev/null 2>&1
"$VBM" guestcontrol "$VM" run --exe 'C:\Windows\System32\cmd.exe' \
    --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    --wait-stdout --wait-stderr --timeout 900000 \
    -- /c "C:\\lab\\$BAT" 2>&1 | tr -d '\r' | grep -E 'EXIT=' || true

rm -f "$STAGING_LINUX/$OUT"
"$VBM" guestcontrol "$VM" copyfrom --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    "C:\\lab\\out\\$OUT" "${STAGING_WIN}\\$OUT" >/dev/null 2>&1
if [ -f "$STAGING_LINUX/$OUT" ]; then cat "$STAGING_LINUX/$OUT"; else echo "[psrun] no output file from $BASE"; fi
