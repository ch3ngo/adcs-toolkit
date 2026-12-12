#!/usr/bin/env bash
# kali-leaf.sh - build an openssl-signed leaf under a CA given as a PFX, with a
# real HTTP AIA + CDP, matching the block-5 H19 artifact shape.
#   ./kali-leaf.sh <ca.pfx> <label> <eku1[,eku2]> [upn]
# Writes /home/labuser/h1b2/www/<label>/{ca.crt,ca.crl,leaf.crt} and <label>.pfx.
set -euo pipefail
PFX="$1"; LABEL="$2"; EKUS="$3"; UPN="${4:-administrator@lab.local}"
W=/home/labuser/h1b2; D="$W/$LABEL"; WWW="$W/www/$LABEL"
BASE=http://10.0.0.50:8085/$LABEL
mkdir -p "$D/newcerts" "$WWW"
openssl pkcs12 -in "$PFX" -nocerts -nodes -passin pass: -out "$D/ca.key" 2>/dev/null
openssl pkcs12 -in "$PFX" -nokeys -passin pass: 2>/dev/null | openssl x509 -out "$D/ca.crt"
# CA database for the CRL this CA must publish
: > "$D/index.txt"; echo 4000 > "$D/serial"; echo 4000 > "$D/crlnumber"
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
openssl req -new -newkey rsa:2048 -nodes -keyout "$D/leaf.key" -out "$D/leaf.csr" \
  -subj "/CN=Administrator/DC=lab/DC=local" 2>/dev/null
EKUEXT=$(echo "$EKUS" | tr ',' '\n' | paste -sd, -)
cat > "$D/leaf.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=$EKUEXT
subjectAltName=otherName:1.3.6.1.4.1.311.20.2.3;UTF8:$UPN
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
crlDistributionPoints=URI:$BASE/ca.crl
authorityInfoAccess=caIssuers;URI:$BASE/ca.crt
EOF
openssl x509 -req -in "$D/leaf.csr" -CA "$D/ca.crt" -CAkey "$D/ca.key" -CAcreateserial \
  -days 365 -extfile "$D/leaf.ext" -out "$D/leaf.crt" 2>/dev/null
openssl pkcs12 -export -out "$D/leaf.pfx" -inkey "$D/leaf.key" -in "$D/leaf.crt" -passout pass:
openssl ca -config "$D/ca.cnf" -gencrl -out "$D/ca.crl" -batch >/dev/null 2>&1
cp "$D/ca.crt" "$D/ca.crl" "$D/leaf.crt" "$WWW/"
echo "label=$LABEL"
echo "ca_subject=$(openssl x509 -in "$D/ca.crt" -noout -subject | sed 's/^subject=//')"
echo "ca_thumbprint=$(openssl x509 -in "$D/ca.crt" -noout -fingerprint -sha1 | cut -d= -f2 | tr -d ':')"
echo "ca_der=$(openssl x509 -in "$D/ca.crt" -outform DER | base64 -w0 | head -c 24)..."
openssl x509 -in "$D/leaf.crt" -noout -subject -issuer -dates
openssl x509 -in "$D/leaf.crt" -noout -text | grep -E 'Basic Constraints|CA:|Extended Key|TLS Web|Smartcard|Authority Information|CRL Distribution' | head -10
echo "leaf_pfx=$D/leaf.pfx"
