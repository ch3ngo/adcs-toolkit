#!/usr/bin/env bash
# 4bc/31-esc14.sh - row 31. Public-Information ACE: grant, carol write, revoke,
# carol write again (remediation proof). bob 4768 with the certificate serial.
# Also re-runs the DC01 ESC13 verify script after the fix.
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh
OUT="$EVID/31-esc14"; mkdir -p "$OUT"
LOG="$OUT/publicinfo.log"
say() { printf '\n[%s] ==== %s ====\n' "$(date '+%H:%M:%S')" "$*" | tee -a "$LOG"; }
guard_branch esc-full "$DC01_NAME"
B64=$(base64 -w0 "$LAB/4bc/pi.py")

say "identity: carol holds no right on bob at baseline (ACE listing, fixed)"
push "$DC01_NAME" "$LAB/ps/W3E-12-dc01-publicinfo.ps1"
gc "$DC01_NAME" 120000 -Command "& 'C:\lab\W3E-12-dc01-publicinfo.ps1' -Action status" | tee -a "$LOG"

say "grant Public-Information write to carol on CN=Bob"
gc "$DC01_NAME" 120000 -Command "& 'C:\lab\W3E-12-dc01-publicinfo.ps1' -Action grant" | tee -a "$LOG"

say "carol writes altSecurityIdentities and mail over LDAPS (ACE present)"
kali "cd /tmp/r3/4bc && echo $B64 | base64 -d > pi.py && python3 pi.py before-revoke" | tee -a "$LOG"

say "revoke the ACE and show the ACL"
gc "$DC01_NAME" 120000 -Command "& 'C:\lab\W3E-12-dc01-publicinfo.ps1' -Action revoke" | tee -a "$LOG"

say "carol writes again after the revoke (expect insufficientAccessRights)"
kali "cd /tmp/r3/4bc && python3 pi.py after-revoke" | tee -a "$LOG"

say "bob 4768 with the certificate serial (bob User cert, PKINIT)"
kali "cd /tmp/r3/4bc && rm -f bob.pfx bob.ccache; timeout 120 certipy req -u bob@lab.local -p 'P@ssw0rd-bob' -ca LAB-CA01-CA -dc-ip 10.0.0.10 -ns 10.0.0.10 -target 10.0.0.11 -template User -out bob > bob-req.txt 2>&1; echo RC=\$? >> bob-req.txt; grep -a 'Request ID\|Got certificate' bob-req.txt; \
 KRB5CCNAME=/tmp/r3/4bc/bob.ccache timeout 150 certipy auth -pfx bob.pfx -dc-ip 10.0.0.10 -ns 10.0.0.10 > bob-auth.txt 2>&1; echo RC=\$? >> bob-auth.txt; grep -a 'Got TGT\|Got hash' bob-auth.txt"
pull_kali_dir /tmp/r3/4bc "$OUT/kali" >/dev/null 2>&1
gc "$DC01_NAME" 200000 -Command "& 'C:\lab\4bc-27-dc-window.ps1' -Start ((Get-Date).AddMinutes(-8).ToString('dd/MM/yyyy HH:mm:ss')) -End ((Get-Date).AddMinutes(1).ToString('dd/MM/yyyy HH:mm:ss')) -Tag esc14bob" | tail -2
pull "$DC01_NAME" 'C:\lab\export\4bc-sec-esc14bob.xml' "$OUT/dc-events-bob-4768.xml"
pull "$DC01_NAME" 'C:\lab\export\4bc-sec-esc14bob.txt' "$OUT/dc-events-bob-counts.txt"

say "ESC13 verify script after the Enrollment Services fix"
push "$DC01_NAME" "$LAB/ps/W3F-01-dc01-esc13.ps1"
gc "$DC01_NAME" 150000 -Command "& 'C:\lab\W3F-01-dc01-esc13.ps1' -Action verify" | tee "$OUT/verify-esc13-fixed.txt" | grep -a "CA object\|RESULT"
echo "RESULT: ROW31_DONE" | tee -a "$LOG"
