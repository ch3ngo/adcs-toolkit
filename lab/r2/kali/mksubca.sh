#!/usr/bin/env bash
# mksubca.sh - build a subordinate CA under the lab CA key (extracted from the
# certutil backup PFX) and a CRL signed by that subordinate, ready to be served
# over HTTP.
#   ./mksubca.sh /tmp/r2/ca.pfx labbackup
# Outputs in /tmp/r2/sub: sub.key sub.crt sub.der sub.pfx ca.crl (sub-CA CRL)
set -uo pipefail
PFX="${1:?ca pfx}"; PASS="${2:-labbackup}"
W=/tmp/r2; SUB=$W/sub
mkdir -p "$SUB/newcerts"; cd "$W" || exit 1

openssl pkcs12 -in "$PFX" -passin "pass:$PASS" -nocerts -nodes -out ca.key 2>/dev/null
openssl pkcs12 -in "$PFX" -passin "pass:$PASS" -clcerts -nokeys -out ca.crt 2>/dev/null
[ -s ca.key ] && [ -s ca.crt ] || { echo "PFX extract failed"; exit 1; }
openssl x509 -in ca.crt -noout -subject -issuer

: > "$SUB/index.txt"
echo 1000 > "$SUB/serial"
echo 1000 > "$SUB/crlnumber"

cat > "$SUB/ca.cnf" <<EOF
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = $SUB
database = \$dir/index.txt
new_certs_dir = \$dir/newcerts
serial = \$dir/serial
crlnumber = \$dir/crlnumber
certificate = $W/ca.crt
private_key = $W/ca.key
default_md = sha256
default_days = 700
default_crl_days = 3650
policy = policy_any
x509_extensions = v3_sub
unique_subject = no
[ policy_any ]
commonName = supplied
[ v3_sub ]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
crlDistributionPoints = URI:http://10.0.0.50:8083/sub/ca.crl
authorityInfoAccess = caIssuers;URI:http://10.0.0.50:8083/sub/ca.crt
EOF

openssl req -new -newkey rsa:2048 -nodes -keyout "$SUB/sub.key" -out "$SUB/sub.csr" \
  -subj "/CN=ESC-R2-Sub-CA/DC=lab/DC=local" 2>/dev/null
openssl ca -batch -config "$SUB/ca.cnf" -in "$SUB/sub.csr" -out "$SUB/sub.crt" 2>&1 | tail -3

# A separate config so the CRL is signed by the subordinate, not by the lab CA.
mkdir -p "$SUB/crl/newcerts"; : > "$SUB/crl/index.txt"; echo 2000 > "$SUB/crl/serial"; echo 2000 > "$SUB/crl/crlnumber"
cat > "$SUB/subca.cnf" <<EOF
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = $SUB/crl
database = \$dir/index.txt
new_certs_dir = \$dir/newcerts
serial = \$dir/serial
crlnumber = \$dir/crlnumber
certificate = $SUB/sub.crt
private_key = $SUB/sub.key
default_md = sha256
default_crl_days = 3650
policy = policy_any
unique_subject = no
[ policy_any ]
commonName = supplied
EOF
openssl ca -batch -config "$SUB/subca.cnf" -gencrl -out "$SUB/ca.crl" 2>&1 | tail -2
openssl x509 -in "$SUB/sub.crt" -outform DER -out "$SUB/sub.der"
openssl pkcs12 -export -inkey "$SUB/sub.key" -in "$SUB/sub.crt" -out "$SUB/sub.pfx" -passout pass: 2>/dev/null
echo "--- sub CA ---"; openssl x509 -in "$SUB/sub.crt" -noout -subject -issuer -dates
openssl x509 -in "$SUB/sub.crt" -noout -text | grep -E "CA:TRUE|Certificate Sign|CRL Sign|URI" | head -6
echo "--- sub CRL (issuer must be ESC-R2-Sub-CA) ---"; openssl crl -in "$SUB/ca.crl" -noout -issuer -lastupdate -nextupdate
ls -l "$SUB"/sub.crt "$SUB"/sub.pfx "$SUB"/ca.crl
