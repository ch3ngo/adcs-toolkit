#!/usr/bin/env bash
# attacker-setup.sh - install and verify the AD CS attacker toolchain inside WSL.
#
# Design notes:
#  - WSL2 runs in mirrored networking mode on this host, so it shares the Windows
#    network stack and reaches 10.0.0.0/24 directly. That makes WSL the
#    attacker box; no extra NIC and no Kali changes are needed.
#  - Everything is installed with pipx (isolated venvs, no sudo needed).
#  - krb5-user (kinit/klist) needs root. Without it certipy and impacket still do
#    full Kerberos (they implement it in Python); only the standalone kinit
#    utility is missing. The command is printed at the end.
#
# Re-runnable: every step checks for the tool first.
set -uo pipefail

DC_IP='10.0.0.10'

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

pipx_ensure() {
    local pkg="$1" bin="$2"
    if command -v "$bin" >/dev/null 2>&1; then
        log "$bin already installed: $("$bin" --version 2>&1 | head -1)"
        return 0
    fi
    log "pipx install $pkg"
    pipx install "$pkg" 2>&1 | tail -3
}

log "--- python ---"
python3 -V

log "--- pipx packages ---"
pipx_ensure certipy-ad certipy
pipx_ensure impacket impacket-secretsdump
pipx_ensure bloodyAD bloodyAD
pipx_ensure coercer coercer
pipx_ensure netexec nxc

log "--- versions ---"
for c in certipy nxc bloodyAD coercer impacket-secretsdump impacket-GetUserSPNs; do
    if command -v "$c" >/dev/null 2>&1; then
        printf '%-26s %s\n' "$c" "$("$c" --version 2>&1 | head -1)"
    else
        printf '%-26s MISSING\n' "$c"
    fi
done

log "--- krb5 user tools ---"
if command -v kinit >/dev/null 2>&1; then
    kinit --version 2>&1 | head -1
else
    log "kinit missing. Install with: sudo apt-get update && sudo apt-get install -y krb5-user"
fi

log "--- reachability to DC01 ${DC_IP} ---"
for port in 88 135 139 389 445; do
    if timeout 4 bash -c "echo > /dev/tcp/${DC_IP}/${port}" 2>/dev/null; then
        echo "  ${DC_IP}:${port} open"
    else
        echo "  ${DC_IP}:${port} unreachable"
    fi
done

if command -v certipy >/dev/null 2>&1; then
    log "--- certipy find smoke test ---"
    certipy find -u "alice@lab.local" -p 'P@ssw0rd-alice' -dc-ip "$DC_IP" -stdout -ns "$DC_IP" 2>&1 | head -25
fi

log "done"
