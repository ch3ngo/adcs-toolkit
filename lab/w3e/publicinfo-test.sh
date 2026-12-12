#!/usr/bin/env bash
# publicinfo-test.sh - open question 33: is altSecurityIdentities still part of the
# exchange Public-Information property set on Server 2022?
# Grants carol only that property set on CN=Bob, has carol try to write
# altSecurityIdentities and mail over LDAPS, then revokes the ACE.
set -uo pipefail
cd "$(dirname "$0")/.."
source ./00-lab-vars.sh
source ./w3e/lib.sh
EVID=../evidence/03-attacks/esc14
mkdir -p "$EVID"
LOG="$EVID/publicinfo.log"
say() { printf '\n[%s] ==== %s ====\n' "$(date '+%H:%M:%S')" "$*" | tee -a "$LOG"; }

say "grant Public-Information write to carol on CN=Bob"
gcasync_start ESC-DC01 ps/W3E-12-dc01-publicinfo.ps1 "-Action grant" >/dev/null
gcwait_log ESC-DC01 W3E-12-dc01-publicinfo.ps1 600 | grep -E "granted|ACE|RESULT" | tee -a "$LOG"

say "carol writes altSecurityIdentities and mail over LDAPS"
SSH_OUT=$(ssh_kali 'export PATH=$HOME/.local/bin:$PATH; python3 - <<PY
from ldap3 import Server, Connection, MODIFY_REPLACE, ALL
srv = Server("10.0.0.10", port=636, use_ssl=True, get_info=ALL)
c = Connection(srv, user="carol@lab.local", password="P@ssw0rd-carol", auto_bind=True)
print("bind:", c.result["description"])
dn = "CN=Bob,CN=Users,DC=lab,DC=local"
print("altSecurityIdentities:", c.modify(dn, {"altSecurityIdentities": [(MODIFY_REPLACE, ["X509:<S>CN=PublicInfoTest"])]}), c.result["description"])
print("mail                 :", c.modify(dn, {"mail": [(MODIFY_REPLACE, ["pit@lab.local"])]}), c.result["description"])
PY')
printf '%s\n' "$SSH_OUT" | tee -a "$LOG"

say "revoke the ACE"
gcasync_start ESC-DC01 ps/W3E-12-dc01-publicinfo.ps1 "-Action revoke" >/dev/null
gcwait_log ESC-DC01 W3E-12-dc01-publicinfo.ps1 600 | grep -E "revoked|no ACE|RESULT" | tee -a "$LOG"
echo "RESULT: PUBLICINFO_DONE" | tee -a "$LOG"
