#!/bin/bash
# h3-eku.sh - H3 CertificateUsage attribute test (block 9)
# Usage: h3-eku.sh <label> [template]
set -u
LABEL="${1:-run}"; TPL="${2:-ESC17-Web}"
mkdir -p /tmp/h3; cd /tmp/h3
export PATH=/home/labuser/cep/bin:$PATH
echo "=== H3 $LABEL: template $TPL + CertificateUsage=clientAuth ==="
cep req -u alice@lab.local -p 'P@ssw0rd-alice' -dc-ip 10.0.0.10 -ns 10.0.0.10 \
  -target 10.0.0.11 -ca LAB-CA01-CA -template "$TPL" \
  --attribute 'CertificateUsage=1.3.6.1.5.5.7.3.2' -out "alice-h3-$LABEL" 2>&1 | tail -6
echo "--- EKU of issued certificate ---"
openssl pkcs12 -in "alice-h3-$LABEL.pfx" -nokeys -passin pass: 2>/dev/null |
  openssl x509 -noout -text | sed -n '/Extended Key Usage/,+3p'
echo "--- notAfter ---"
openssl pkcs12 -in "alice-h3-$LABEL.pfx" -nokeys -passin pass: 2>/dev/null | openssl x509 -noout -enddate
