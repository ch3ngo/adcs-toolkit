#!/usr/bin/env bash
# W3 ESC3 Linux transcript: Certificate Request Agent certificate, condition 1
# (v1 target, no issuance requirement) vs condition 2 (v2 target that requires
# an authorised signature with the CRA policy), plus the 0x800 matrix.
set -u
LABEL="${1:-escfull}"
DC=10.0.0.10
CA=10.0.0.11
CANAME=LAB-CA01-CA
UP='alice@lab.local'
PW='P@ssw0rd-alice'
WORK="$HOME/w3/esc3-$LABEL"
rm -rf "$WORK"; mkdir -p "$WORK"; cd "$WORK" || exit 1

run() {
  echo "==================================================================="
  echo "\$ $*"
  echo "-------------------------------------------------------------------"
  "$@" 2>&1
  echo "[exit=$?]"
  echo
}
eku() {
  certipy cert -pfx "$1" -nokey -out "${1%.pfx}.crt" >/dev/null 2>&1
  echo "\$ openssl x509 -in ${1%.pfx}.crt -noout -text | sed -n '/Extended Key Usage/,+3p'"
  openssl x509 -in "${1%.pfx}.crt" -noout -text | sed -n '/Extended Key Usage/,+3p'
  echo
}

echo "### ESC3 Linux transcript, label=$LABEL, $(date -u '+%Y-%m-%dT%H:%M:%SZ') UTC"
echo

echo "########## 1. the Certificate Request Agent certificate ##########"
run certipy req -u "$UP" -p "$PW" -dc-ip "$DC" -ns "$DC" -target "$CA" \
    -ca "$CANAME" -template ESC3-Agent -out agent
eku agent.pfx
run certipy auth -pfx agent.pfx -dc-ip "$DC" -ns "$DC"

echo "########## 2. condition 1: v1 target (User), no issuance requirement ##########"
run certipy req -u "$UP" -p "$PW" -dc-ip "$DC" -ns "$DC" -target "$CA" \
    -ca "$CANAME" -template User -pfx agent.pfx -on-behalf-of 'LAB\bob' -out bob-v1
if [ -f bob-v1.pfx ]; then
  eku bob-v1.pfx
  run certipy auth -pfx bob-v1.pfx -dc-ip "$DC" -ns "$DC"
fi

echo "########## 3. condition 2: v2 target that requires 1 authorised signature (ESC3-Target) ##########"
run certipy req -u "$UP" -p "$PW" -dc-ip "$DC" -ns "$DC" -target "$CA" \
    -ca "$CANAME" -template ESC3-Target -pfx agent.pfx -on-behalf-of 'LAB\carol' -out carol-v2-ra1
if [ -f carol-v2-ra1.pfx ]; then
  run certipy auth -pfx carol-v2-ra1.pfx -dc-ip "$DC" -ns "$DC"
fi

echo "########## 4. agent certificate survives template removal ##########"
echo "(the template is unlinked on the CA separately; this request reuses agent.pfx)"

echo "########## 5. Q6 matrix: 0x800 ALLOW_ENROLL_ON_BEHALF_OF ##########"
echo "Two attempts per template: A = CRA agent certificate, B = no agent at all."
for T in W3-800-v1-ra0 W3-800-v1-ra1 W3-800-v2-ra0 W3-800-v2-ra1 \
         W3-n800-v1-ra0 W3-n800-v1-ra1 W3-n800-v2-ra0 W3-n800-v2-ra1; do
  echo
  echo "----- $T : A (with CRA agent) -----"
  run certipy req -u "$UP" -p "$PW" -dc-ip "$DC" -ns "$DC" -target "$CA" \
      -ca "$CANAME" -template "$T" -pfx agent.pfx -on-behalf-of 'LAB\bob' -out "obo-$T"
  echo "----- $T : B (no agent certificate) -----"
  run certipy req -u "$UP" -p "$PW" -dc-ip "$DC" -ns "$DC" -target "$CA" \
      -ca "$CANAME" -template "$T" -on-behalf-of 'LAB\bob' -out "noagent-$T"
done

echo "########## files ##########"
ls -la
