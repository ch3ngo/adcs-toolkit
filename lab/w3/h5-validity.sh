#!/bin/bash
# h5-validity.sh - H5 ExpirationDate / ValidityPeriod attribute test (block 9)
# Usage: h5-validity.sh <label> <mode: exp|years|plain>
set -u
LABEL="${1:-run}"; MODE="${2:-exp}"
mkdir -p /tmp/h5; cd /tmp/h5
export PATH=/home/labuser/cep/bin:$PATH
ARGS=()
case "$MODE" in
  exp)   ARGS=(--attribute 'ExpirationDate=Fri, 01 Jan 2100 00:00:00 GMT') ;;
  years) ARGS=(--attribute 'ValidityPeriod=Years' --attribute 'ValidityPeriodUnits=50') ;;
esac
echo "=== H5 $LABEL mode=$MODE ==="
cep req -u alice@lab.local -p 'P@ssw0rd-alice' -dc-ip 10.0.0.10 -ns 10.0.0.10 \
  -target 10.0.0.11 -ca LAB-CA01-CA -template User "${ARGS[@]}" \
  -out "alice-h5-$LABEL" 2>&1 | tail -6
echo "--- notBefore/notAfter ---"
openssl pkcs12 -in "alice-h5-$LABEL.pfx" -nokeys -passin pass: 2>/dev/null |
  openssl x509 -noout -startdate -enddate
