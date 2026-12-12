#!/bin/bash
# 30-707.sh <tag> - ESC14 live matrix on the patched pair with the forged
# ClientAuth no-SAN certificate. Caller sets SCBE.
set -u
export PATH=$HOME/.local/bin:$HOME/cep/bin:$PATH; unset KRB5CCNAME
TAG="${1:?tag}"
D=10.0.0.10
say() { printf '\n[%s] ==== %s ====\n' "$(date +%H:%M:%S)" "$*"; }

say "0 forge the no-SAN ClientAuth leaf (same shape as the 587 run)"
python3 forge_root_leaf.py LAB-CA01-CA.pfx bob-nosan-$TAG --dn "CN=Bob,CN=Users,DC=lab,DC=local" 2>&1 | tee forge-$TAG.txt

say "1 mapping strings"
python3 esc14.py bob-nosan-$TAG.pfx --print 2>&1 | tee strings-$TAG.txt

say "2 live matrix ($TAG): both IssuerSubject orders, SKI, IssuerSerial, SHA1 variants"
rm -f /tmp/pfin/bob.ccache
python3 esc14.py bob-nosan-$TAG.pfx issuersubject issuersubject_certutil ski \
  issuerserial issuerserial_certutil sha1pukey sha1pukeybits 2>&1 | tee matrix-$TAG.txt

echo "RESULT: ROW30_$TAG_DONE"
