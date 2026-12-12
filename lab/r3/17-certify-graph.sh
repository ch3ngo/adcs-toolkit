#!/usr/bin/env bash
# Item 17: capture Certify 2.0's 4886/4887 as alice and run escaudit plus
# bh-adcs-graph against the live lab. Esc-full (587) is the branch the original
# Request 32 came from.
set -uo pipefail
BR="${BR:-esc-full}"
. "$(dirname "$0")/lib.sh"
OUT="$EVID/17"; mkdir -p "$OUT"; cd "$LAB"
guard_branch esc-full
: > "$OUT/run.log"
req_warm() { local d=$(( $(date +%s) + 2400 )) i=0
  while [ "$(date +%s)" -lt "$d" ]; do i=$((i+1))
    kali "rm -f wtest.pfx; timeout 120 certipy req -u alice@lab.local -p 'P@ssw0rd-alice' -ca LAB-CA01-CA -dc-ip 10.0.0.10 -ns 10.0.0.10 -target 10.0.0.11 -template User -out wtest > wtest-req.txt 2>&1; echo RC=\$? >> wtest-req.txt"
    kali "grep -q 'Successfully requested certificate' wtest-req.txt" >/dev/null 2>&1 && return 0
    sleep 60; done; return 1; }

log "wait for CA warm"
req_warm || log "warm wait failed"

log "Certify request as alice on CA01"
push "$CA01_NAME" r3/ps/r3-26-certify-request.ps1
push "$CA01_NAME" ps/run-as-alice.ps1
gc "$CA01_NAME" 600000 -Command "& 'C:\lab\run-as-alice.ps1' -Script 'C:\lab\r3-26-certify-request.ps1'" | tail -20 | tee -a "$OUT/run.log"
pull "$CA01_NAME" 'C:\lab\r3\certify-17-console.txt' "$OUT/certify-17-console.txt"
pull "$CA01_NAME" 'C:\lab\r3\certify-17.txt' "$OUT/certify-17-raw.txt"

log "CA 4886/4887/4888 capture"
push "$CA01_NAME" r3/ps/r3-27-ca-events.ps1
gc "$CA01_NAME" 180000 -Command "& 'C:\lab\r3-27-ca-events.ps1' -Minutes 20 -Tag 17" | tail -3 | tee -a "$OUT/run.log"
pull "$CA01_NAME" 'C:\lab\export\r3-ca-events-17.xml' "$OUT/ca-events-17.xml"

log "escaudit + bh-adcs-graph on Kali"
tar czf /tmp/adcs-lab/r3-tools.tgz -C "$BASE" escaudit bh-adcs-graph
SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null kali@10.0.1.154 "mkdir -p /tmp/r3 && cat > /tmp/r3/tools.tgz" < /tmp/adcs-lab/r3-tools.tgz 2>/dev/null
kali_raw "cd /tmp/r3 && tar xzf tools.tgz && rm tools.tgz; ls -d /tmp/r3/escaudit /tmp/r3/bh-adcs-graph"
kali_raw "cd /tmp/r3/escaudit && ./bin/escaudit collect --dc-ip 10.0.0.10 -u alice@lab.local -p 'P@ssw0rd-alice' --json /tmp/r3/escaudit-alice.json > /tmp/r3/escaudit-collect.txt 2>&1; echo RC=\$? >> /tmp/r3/escaudit-collect.txt; tail -3 /tmp/r3/escaudit-collect.txt"
kali_raw "cd /tmp/r3/escaudit && ./bin/escaudit analyze /tmp/r3/escaudit-alice.json --table > /tmp/r3/escaudit-analyze.txt 2>&1; echo RC=\$? >> /tmp/r3/escaudit-analyze.txt; tail -5 /tmp/r3/escaudit-analyze.txt"
kali_raw "cd /tmp/r3 && PYTHONPATH=/tmp/r3/bh-adcs-graph python3 -m bh_adcs_graph escaudit-alice.json -o graph.json --validate --stats > /tmp/r3/bh-graph.txt 2>&1; echo RC=\$? >> /tmp/r3/bh-graph.txt; tail -8 /tmp/r3/bh-graph.txt"

for f in escaudit-collect escaudit-analyze bh-graph; do
    SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null kali@10.0.1.154 "cat /tmp/r3/$f.txt" 2>/dev/null > "$OUT/$f.txt"
done
SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null kali@10.0.1.154 "cat /tmp/r3/graph.json" 2>/dev/null > "$OUT/graph.json"

{
  echo "item17 Certify events + bh-adcs-graph, branch=$BR, date=$(date '+%d/%m/%Y %H:%M:%S')"
  echo "--- Certify console ---"; tail -20 "$OUT/certify-17-console.txt" 2>/dev/null
  echo "--- CA events ---"; grep -aE '<!-- id=|CertificateTemplate|Attributes|Requester|RequestID' "$OUT/ca-events-17.xml" 2>/dev/null | head -12
  echo "--- escaudit collect ---"; tail -4 "$OUT/escaudit-collect.txt" 2>/dev/null
  echo "--- escaudit analyze ---"; tail -12 "$OUT/escaudit-analyze.txt" 2>/dev/null
  echo "--- bh-adcs-graph ---"; cat "$OUT/bh-graph.txt" 2>/dev/null
  echo "--- graph edges ---"; python3 -c "import json,sys; d=json.load(open('$OUT/graph.json')); print('nodes',len(d.get('nodes',[])),'edges',len(d.get('edges',[])))" 2>/dev/null
} > "$OUT/summary.txt"
cat "$OUT/summary.txt"
echo "RESULT: ITEM17_DONE"
