#!/usr/bin/env bash
# kali.sh - run a command on the Kali attacker box over SSH (askpass pattern).
#   ./w3b12/kali.sh 'certipy find ...'
set -uo pipefail
cd "$(dirname "$0")/.."
ASKPASS=/tmp/adcs-lab/askpass.sh
[ -x "$ASKPASS" ] || { printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"; }
SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
  -o ConnectTimeout=10 kali@10.0.1.154 \
  "export PATH=\$HOME/.local/bin:\$PATH; $*" 2>&1
