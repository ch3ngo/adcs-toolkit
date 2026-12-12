#!/usr/bin/env bash
# r3/warm-wait.sh <branch> - poll a User request until the CA actually issues
# after a CertSvc restart, then write the proof certificate. No CA changes.
set -uo pipefail
BR="${1:-patched-3932}"
. "$(dirname "$0")/lib.sh"
OUT="$EVID/_prep"; mkdir -p "$OUT"
LOG="$OUT/warm-$BR.log"; : > "$LOG"
for i in $(seq 1 40); do
    kali "cd /tmp/r3/$BR && rm -f ww.pfx ww-req.txt; timeout 120 certipy req -u alice@lab.local -p 'P@ssw0rd-alice' -ca LAB-CA01-CA -dc-ip 10.0.0.10 -ns 10.0.0.10 -target 10.0.0.11 -template User -out ww > ww-req.txt 2>&1; echo RC=\$? >> ww-req.txt"
    if kali "grep -q 'Successfully requested certificate' /tmp/r3/$BR/ww-req.txt" >/dev/null 2>&1; then
        echo "WARM at attempt $i $(date '+%d/%m/%Y %H:%M:%S')" | tee -a "$LOG"
        kali "grep -aE 'Request ID|Got certificate|RC=' /tmp/r3/$BR/ww-req.txt" | tee -a "$LOG"
        echo "RESULT: CA_WARM_AT_$i"
        exit 0
    fi
    echo "attempt $i cold $(date '+%H:%M:%S')" | tee -a "$LOG"
    sleep 60
done
echo "RESULT: CA_STILL_COLD"
exit 1
