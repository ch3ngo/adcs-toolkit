#!/usr/bin/env bash
# h1r2-build.sh - build a TLS server cert and a code-signing cert under a CA pfx
# that is recorded in the CA database (so it can be revoked), serving AIA/CDP.
#   ./h1r2-build.sh /tmp/h1b/h1r2.pfx
set -euo pipefail
PFX="$1"
W=/home/labuser/h1b2; L=h1r2; D="$W/$L"; WWW="$W/www/$L"; BASE=http://10.0.0.50:8085/$L
mkdir -p "$D" "$WWW"
openssl pkcs12 -in "$PFX" -nocerts -nodes -passin pass: 2>/dev/null > "$D/ca.key"
openssl pkcs12 -in "$PFX" -nokeys -passin pass: 2>/dev/null | openssl x509 -out "$D/ca.crt"
: > "$D/index.txt"; echo 5000 > "$D/serial"; echo 5000 > "$D/crlnumber"
cat > "$D/ca.cnf" <<EOF
[ca]
default_ca = CA_default
[CA_default]
dir = $D
database = \$dir/index.txt
new_certs_dir = \$dir/newcerts
certificate = \$dir/ca.crt
private_key = \$dir/ca.key
serial = \$dir/serial
crlnumber = \$dir/crlnumber
default_md = sha256
default_crl_days = 365
policy = policy_any
unique_subject = no
[policy_any]
commonName = optional
EOF
mkdir -p "$D/newcerts"
build() { # build <name> <subject> <eku> <sanline>
  local n="$1" subj="$2" eku="$3" san="$4"
  openssl req -new -newkey rsa:2048 -nodes -keyout "$D/$n.key" -out "$D/$n.csr" -subj "$subj" 2>/dev/null
  { echo "basicConstraints=CA:FALSE"; echo "keyUsage=critical,digitalSignature,keyEncipherment";
    echo "extendedKeyUsage=$eku"; [ -n "$san" ] && echo "subjectAltName=$san";
    echo "subjectKeyIdentifier=hash"; echo "authorityKeyIdentifier=keyid,issuer";
    echo "crlDistributionPoints=URI:$BASE/ca.crl"; echo "authorityInfoAccess=caIssuers;URI:$BASE/ca.crt"; } > "$D/$n.ext"
  openssl x509 -req -in "$D/$n.csr" -CA "$D/ca.crt" -CAkey "$D/ca.key" -CAcreateserial -days 365 \
    -extfile "$D/$n.ext" -out "$D/$n.crt" 2>/dev/null
  openssl pkcs12 -export -out "$D/$n.pfx" -inkey "$D/$n.key" -in "$D/$n.crt" -passout pass:'P@ssw0rd'
}
build srv "/CN=wsus.lab.local" serverAuth "DNS:wsus.lab.local"
build cs "/CN=H1R2 Signer/O=lab.local" codeSigning ""
openssl ca -config "$D/ca.cnf" -gencrl -out "$D/ca.crl" -batch >/dev/null 2>&1
cp "$D/ca.crt" "$D/ca.crl" "$D/srv.crt" "$D/cs.crt" "$WWW/"
echo "ca_thumb=$(openssl x509 -in "$D/ca.crt" -noout -fingerprint -sha1 | cut -d= -f2)"
openssl x509 -in "$D/ca.crt" -noout -subject -issuer -ext basicConstraints,keyUsage,extendedKeyUsage
'~DONE'
