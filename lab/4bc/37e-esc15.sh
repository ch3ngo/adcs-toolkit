#!/usr/bin/env bash
# 4bc/37e-esc15.sh - row 37 stage C2: the two missing raw-CSR cells at fixed
# filenames, plus a full dump of the ESS-on certificate.
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh
OUT="$EVID/37-esc15"; mkdir -p "$OUT"
guard_branch esc-full "$DC01_NAME"

dump() { # dump <cer> <tag>
  local cer="$1" tag="$2"
  gc "$DC01_NAME" 200000 -Command "certutil -dump '$cer' > C:\lab\export\4bc-37-dump-$tag.txt 2>&1" >/dev/null 2>&1
  pull "$DC01_NAME" "C:\\lab\\export\\4bc-37-dump-$tag.txt" "$OUT/dump-$tag.txt" || return 1
  iconv -f UTF-16LE -t UTF-8 "$OUT/dump-$tag.txt" 2>/dev/null > "$OUT/dump-$tag.utf8.txt" || cp "$OUT/dump-$tag.txt" "$OUT/dump-$tag.utf8.txt"
  grep -aA4 "Application Policies" "$OUT/dump-$tag.utf8.txt" | head -8
  grep -a "1.3.6.1.5.5.7.3" "$OUT/dump-$tag.utf8.txt" | head -4
}

log "certificate issued when the list was reverted (Request 40)"
dump 'C:\lab\e15-reverted.cer' reverted

log "re-apply DisableExtensionList +OID and restart"
gc "$CA01_NAME" 300000 -Command "certutil -setreg policy\DisableExtensionList +1.3.6.1.4.1.311.21.10 > C:\lab\export\4bc-37-on2.txt 2>&1; Restart-Service CertSvc -Force; Start-Sleep 20; certutil -ping >> C:\lab\export\4bc-37-on2.txt; certutil -getreg policy\DisableExtensionList >> C:\lab\export\4bc-37-on2.txt" >/dev/null 2>&1
pull "$CA01_NAME" 'C:\lab\export\4bc-37-on2.txt' "$OUT/setreg-on2.txt"

log "submit the same raw CSR with the OID disabled"
gc "$DC01_NAME" 200000 -Command "certreq -submit -f -config 'CA01.lab.local\LAB-CA01-CA' -attrib 'CertificateTemplate:ESC15-V1ESS' 'C:\lab\e15raw.der' 'C:\lab\e15-rem.cer' > C:\lab\export\4bc-37-rem.txt 2>&1; ('RC=' + \$LASTEXITCODE + ' cer=' + (Test-Path 'C:\lab\e15-rem.cer')) | Add-Content C:\lab\export\4bc-37-rem.txt" >/dev/null 2>&1
pull "$DC01_NAME" 'C:\lab\export\4bc-37-rem.txt' "$OUT/rawcsr-rem.txt"
iconv -f UTF-16LE -t UTF-8 "$OUT/rawcsr-rem.txt" 2>/dev/null > "$OUT/rawcsr-rem.utf8.txt" || cp "$OUT/rawcsr-rem.txt" "$OUT/rawcsr-rem.utf8.txt"
grep -a "RequestId\|RC=\|Issued\|Denied" "$OUT/rawcsr-rem.utf8.txt" | head -5
dump 'C:\lab\e15-rem.cer' rem

log "revert the list again and confirm empty"
gc "$CA01_NAME" 300000 -Command "certutil -setreg policy\DisableExtensionList -1.3.6.1.4.1.311.21.10 > C:\lab\export\4bc-37-off2.txt 2>&1; Restart-Service CertSvc -Force; Start-Sleep 20; certutil -ping >> C:\lab\export\4bc-37-off2.txt; certutil -getreg policy\DisableExtensionList >> C:\lab\export\4bc-37-off2.txt" >/dev/null 2>&1
pull "$CA01_NAME" 'C:\lab\export\4bc-37-off2.txt' "$OUT/setreg-off2.txt"
tail -8 "$OUT/setreg-off2.txt" | iconv -f UTF-16LE -t UTF-8 2>/dev/null || tail -8 "$OUT/setreg-off2.txt"
log "ROW37E_DONE"
