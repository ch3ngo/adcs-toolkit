#!/usr/bin/env bash
# kali-run.sh - run a shell command on the Kali attacker over SSH from WSL.
# Usage: ./kali-run.sh 'command string'
# Prints the remote stdout/stderr. Used by the wave 3 attack blocks.
set -uo pipefail
ASKPASS=/tmp/adcs-lab/askpass.sh
if [ ! -x "$ASKPASS" ]; then
    printf '#!/bin/sh\necho kali\n' > "$ASKPASS"
    chmod +x "$ASKPASS"
fi
SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=15 \
    kali@10.0.1.154 "export PATH=\$HOME/.local/bin:\$PATH; $1" 2>&1 | grep -v '^Warning: Permanently added'
