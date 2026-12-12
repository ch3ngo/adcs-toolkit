#!/usr/bin/env bash
# attacker-setup-kali.sh - turn the existing Kali VM into the lab.local attacker box.
#
# Why Kali instead of WSL: this host runs WSL2 with mirrored networking that was
# started before the lab host-only adapter existed, so WSL has no route to
# 10.0.0.0/24 and adding one needs root inside WSL. The Kali VM already has
# a bridged NIC on the LAN, which WSL can reach over SSH, so it is the attacker:
#   eth0 = bridged  10.0.1.x  (management, SSH from WSL)
#   eth1 = host-only 10.0.0.50 (lab, attacker side)
#
# Run inside the Kali guest:  bash /tmp/attacker-setup-kali.sh
set -uo pipefail
SUDO='sudo -S'
KPASS='kali'

step() { echo "=== STEP: $* ==="; }

step "1 lab address on eth1"
echo "$KPASS" | $SUDO nmcli connection delete lab-static >/dev/null 2>&1 || true
echo "$KPASS" | $SUDO nmcli connection add type ethernet ifname eth1 con-name lab-static \
    ipv4.method manual ipv4.addresses 10.0.0.50/24 ipv4.never-default yes ipv6.method ignore 2>&1 | tail -2
echo "$KPASS" | $SUDO nmcli connection up lab-static 2>&1 | tail -2
ip -4 -o addr show eth1

step "2 ssh for WSL access"
echo "$KPASS" | $SUDO systemctl enable --now ssh 2>&1 | tail -2
systemctl is-active ssh
ss -ltnp 2>/dev/null | grep ':22 ' | head -2

step "3 apt packages"
echo "$KPASS" | $SUDO apt-get update -qq 2>&1 | tail -3
echo "$KPASS" | $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    krb5-user pipx sshpass libkrb5-dev 2>&1 | tail -5
dpkg -l krb5-user 2>/dev/null | tail -1
command -v pipx || echo "pipx missing"

step "4 python tools"
export PATH="$HOME/.local/bin:$PATH"
for pkg in certipy-ad impacket bloodyAD coercer netexec; do
    if pipx list 2>/dev/null | grep -qi "package $pkg "; then
        echo "$pkg already in pipx"
    else
        pipx install "$pkg" 2>&1 | tail -3
    fi
done

step "5 versions"
export PATH="$HOME/.local/bin:$PATH"
for c in certipy nxc bloodyAD coercer impacket-secretsdump impacket-GetUserSPNs kinit; do
    if command -v "$c" >/dev/null 2>&1; then
        printf '%-26s %s\n' "$c" "$("$c" --version 2>&1 | head -1)"
    else
        printf '%-26s MISSING\n' "$c"
    fi
done

step "6 reachability to the lab"
for ip in 10.0.0.10 10.0.0.11 10.0.0.12; do
    for port in 88 389 445 80; do
        if timeout 3 bash -c "echo > /dev/tcp/${ip}/${port}" 2>/dev/null; then
            echo "  ${ip}:${port} open"
        else
            echo "  ${ip}:${port} closed"
        fi
    done
done

echo "=== attacker-setup-kali done ==="
