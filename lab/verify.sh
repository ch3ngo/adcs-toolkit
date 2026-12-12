#!/usr/bin/env bash
# verify.sh - prove the base lab is healthy, from the attacker VM.
#
# Transport: SSH from WSL to the Kali VM over its bridged NIC. WSL cannot route
# to 10.0.0.0/24 (mirrored networking did not pick up the host-only adapter),
# but it can reach Kali on the LAN, and Kali has 10.0.0.50 on the lab segment.
# SSH is also far more reliable than guestcontrol for repeated calls.
#
# Every check writes its own file under evidence/00-base/.
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh

KALI_IP="${KALI_IP:-10.0.1.154}"
KALI_USER='kali'
EVID='/opt/adcs-lab/evidence/00-base'
ASKPASS='/tmp/adcs-lab/askpass.sh'
mkdir -p "$EVID"
printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

k() {   # k <remote command>
    SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force \
    setsid ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=10 -o LogLevel=ERROR \
        "${KALI_USER}@${KALI_IP}" "export PATH=\$HOME/.local/bin:\$PATH; $*"
}

log "--- attacker reachability to the lab ---"
k 'for ip in 10.0.0.10 10.0.0.11 10.0.0.12; do for p in 53 80 88 135 139 389 445 636 3268; do if timeout 3 bash -c "echo > /dev/tcp/$ip/$p" 2>/dev/null; then echo "$ip:$p open"; else echo "$ip:$p closed"; fi; done; done' \
    | tee "${EVID}/reachability.txt" | tail -30

log "--- dns ---"
k 'nslookup lab.local 10.0.0.10; nslookup ca01.lab.local 10.0.0.10' \
    > "${EVID}/dns-esc-lab.txt" 2>&1
tail -10 "${EVID}/dns-esc-lab.txt"

log "--- certipy find as alice ---"
k 'certipy find -u alice@lab.local -p "P@ssw0rd-alice" -dc-ip 10.0.0.10 -ns 10.0.0.10 -ldap-scheme ldap -stdout 2>&1' \
    > "${EVID}/certipy-find-alice.txt" 2>&1
grep -E "Found [0-9]+ certificate|CA Name|DNS Name|Templates|Web Enrollment" "${EVID}/certipy-find-alice.txt" | head -12

log "--- User template request as alice (RPC against the CA) ---"
k 'cd /tmp && rm -f alice.pfx && certipy req -u alice@lab.local -p "P@ssw0rd-alice" -ca LAB-CA01-CA -template User -dc-ip 10.0.0.10 -target 10.0.0.11 -ns 10.0.0.10 -ldap-scheme ldap 2>&1' \
    > "${EVID}/certipy-req-user-alice.txt" 2>&1
tail -12 "${EVID}/certipy-req-user-alice.txt"

log "--- certipy auth with the issued certificate ---"
k 'cd /tmp && rm -f alice.ccache && certipy auth -pfx alice.pfx -dc-ip 10.0.0.10 -ns 10.0.0.10 2>&1' \
    > "${EVID}/certipy-auth-alice.txt" 2>&1
tail -12 "${EVID}/certipy-auth-alice.txt"

log "--- certsrv (ESC8 surface) over NTLM ---"
k 'curl -s -o /dev/null -w "certsrv_anon=%{http_code}\n" http://10.0.0.11/certsrv/; curl -s -o /dev/null -w "certsrv_ntlm_alice=%{http_code}\n" --ntlm -u "LAB\\alice:P@ssw0rd-alice" http://10.0.0.11/certsrv/' \
    > "${EVID}/certsrv-http.txt" 2>&1
cat "${EVID}/certsrv-http.txt"

log "--- pull the issued certificate artefacts ---"
k 'cd /tmp && base64 -w0 alice.pfx' > "${EVID}/alice.pfx.b64" 2>&1
log "evidence in $EVID:"
ls -l "$EVID" | tail -12
