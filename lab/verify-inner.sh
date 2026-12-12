#!/usr/bin/env bash
# verify-inner.sh - runs INSIDE the Kali attacker VM. Do not run on the host.
# Writes evidence into /home/labuser/ev and prints progress.
set -uo pipefail

DC=10.0.0.10
CA=10.0.0.11
SRV=10.0.0.12
EV=/home/labuser/ev
rm -rf "$EV"; mkdir -p "$EV"
export PATH="$HOME/.local/bin:$PATH"

echo "--- 1. reachability matrix ---"
{
  for ip in "$DC" "$CA" "$SRV"; do
    for port in 53 80 88 135 139 389 445 636 3268; do
      if timeout 3 bash -c "echo > /dev/tcp/${ip}/${port}" 2>/dev/null; then
        echo "${ip}:${port} open"
      else
        echo "${ip}:${port} closed"
      fi
    done
  done
} | tee "$EV/reachability.txt"

echo "--- 2. dns ---"
{ nslookup lab.local "$DC"; nslookup dc01.lab.local "$DC"; } > "$EV/dns.txt" 2>&1
tail -6 "$EV/dns.txt"

echo "--- 3. certipy find as alice ---"
certipy find -u alice@lab.local -p 'P@ssw0rd-alice' -dc-ip "$DC" -ns "$DC" -stdout \
    > "$EV/certipy-find-alice.txt" 2>&1
echo "exit=$?"
grep -E "Certipy|Certificate Authorities|CA Name|Templates|Vulnerab|ESC" "$EV/certipy-find-alice.txt" | head -20

echo "--- 4. User template request as alice ---"
cd "$EV"
certipy req -u alice@lab.local -p 'P@ssw0rd-alice' -ca LAB-CA01-CA -template User \
    -dc-ip "$DC" -ns "$DC" > "$EV/certipy-req-user-alice.txt" 2>&1
echo "exit=$?"
tail -12 "$EV/certipy-req-user-alice.txt"

echo "--- 5. certipy auth with the pfx ---"
PFX=$(ls -1 "$EV"/*.pfx 2>/dev/null | head -1)
if [ -n "$PFX" ]; then
    certipy auth -pfx "$PFX" -dc-ip "$DC" -ns "$DC" > "$EV/certipy-auth-alice.txt" 2>&1
    echo "exit=$?"
    tail -12 "$EV/certipy-auth-alice.txt"
else
    echo "no pfx produced" | tee "$EV/certipy-auth-alice.txt"
fi

echo "--- 6. certificatesrv check over NTLM ---"
curl -s -o /dev/null -w "certsrv_anon=%{http_code}\n" "http://$CA/certsrv/" | tee "$EV/certsrv.txt"
curl -s -o /dev/null -w "certsrv_ntlm_alice=%{http_code}\n" --ntlm -u 'LAB\alice:P@ssw0rd-alice' "http://$CA/certsrv/" | tee -a "$EV/certsrv.txt"

echo "EVIDENCE_READY"
