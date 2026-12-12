#!/usr/bin/env bash
# NOTE: this driver ran against the patched-0707-dconly branch, which predates
# item 45, so the old shared password 'P@ssw0rd-user' is correct there.
# The esc-full baseline uses the distinct passwords (see 00-lab-vars.sh).
# r1-item39.sh - item 39: capture 5058/5061 around the four key operations.
# Runs on the WSL side, drives CA01 and Kali in order.
set -uo pipefail
cd "$(dirname "$0")/.."
EV=/opt/adcs-lab/evidence/05-retests/r1
mkdir -p "$EV"

say() { printf '\n########## %s ##########\n' "$*"; }

say "1. baseline (before any operation)"
./w3b12/prun.sh ESC-CA01 w3b12/ps/w3b12-30-ca01-events.ps1 r1-39-baseline -Tag item39-baseline 2>&1 | tr -d '\r' | tee "$EV/30-5058-baseline.txt" | tail -20

say "2. (a) CertSvc restart"
./w3b12/prun.sh ESC-CA01 w3b12/ps/w3b12-35-ca01-restart-certsrv.ps1 r1-39-restart 2>&1 | tr -d '\r' | tee "$EV/31-5058-certsrv-restart.txt" | tail -12
./w3b12/prun.sh ESC-CA01 w3b12/ps/w3b12-30-ca01-events.ps1 r1-39-restart-ev -Tag item39a-restart 2>&1 | tr -d '\r' | tee "$EV/31b-5058-certsrv-restart-events.txt" | tail -30

say "3. (b) certutil -backupkey"
./w3b12/prun.sh ESC-CA01 w3b12/ps/w3b12-36-ca01-backupkey.ps1 r1-39-backupkey 2>&1 | tr -d '\r' | tee "$EV/32-5058-backupkey.txt" | tail -14
./w3b12/prun.sh ESC-CA01 w3b12/ps/w3b12-30-ca01-events.ps1 r1-39-backupkey-ev -Tag item39b-backupkey 2>&1 | tr -d '\r' | tee "$EV/32b-5058-backupkey-events.txt" | tail -30

say "4. (c) certipy ca -backup from Kali as Administrator"
./w3b12/kali.sh 'cd /tmp && rm -f r1ca.pfx && certipy ca -u Administrator@lab.local -p "P@ssw0rd" -dc-ip 10.0.0.10 -ns 10.0.0.10 -target 10.0.0.11 -ca LAB-CA01-CA -backup 2>&1 | tail -12' 2>&1 | tee "$EV/33-5058-certipy-backup-kali.txt" | tail -14
./w3b12/prun.sh ESC-CA01 w3b12/ps/w3b12-30-ca01-events.ps1 r1-39-certipy-ev -Tag item39-certipy 2>&1 | tr -d '\r' | tee "$EV/34-5058-certipy-backup-events.txt" | tail -30

say "5. (d) plain issuance"
./w3b12/kali.sh 'cd /tmp && rm -f r1plain.pfx && certipy req -u bob@lab.local -p "P@ssw0rd-user" -dc-ip 10.0.0.10 -ns 10.0.0.10 -target 10.0.0.11 -ca LAB-CA01-CA -template User -out r1plain 2>&1 | tail -6' 2>&1 | tee "$EV/35-5058-plain-issuance-req.txt" | tail -8
./w3b12/prun.sh ESC-CA01 w3b12/ps/w3b12-30-ca01-events.ps1 r1-39-plain-ev -Tag item39-plain 2>&1 | tr -d '\r' | tee "$EV/36-5058-plain-issuance-events.txt" | tail -30
