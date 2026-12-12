#!/usr/bin/env bash
# push.sh - copy a file from Kali into a lab guest as C:\lab\<name>.
#   ./w3b9/push.sh ESC-DC01 /home/labuser/x.cer x.cer
set -uo pipefail
cd "$(dirname "$0")/.."
source ./00-lab-vars.sh
ASKPASS=/tmp/adcs-lab/askpass.sh
[ -x "$ASKPASS" ] || { printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"; }
ssh_k() { SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force setsid ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR kali@10.0.1.154 "$@" 2>&1; }
VM="$1"; SRC="$2"; NAME="$3"
b64=$(ssh_k "base64 -w0 '$SRC'")
echo "$b64" | base64 -d > "$STAGING_LINUX/$NAME"
"$VBM" guestcontrol "$VM" rm --username "$ADMIN_USER" --password "$ADMIN_PASS" "C:\\lab\\$NAME" >/dev/null 2>&1 || true
"$VBM" guestcontrol "$VM" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    "${STAGING_WIN}\\$NAME" "C:\\lab\\$NAME" >/dev/null 2>&1
"$VBM" guestcontrol "$VM" run --exe 'C:\Windows\System32\cmd.exe' \
    --username "$ADMIN_USER" --password "$ADMIN_PASS" --wait-stdout --timeout 30000 \
    -- /c "dir C:\\lab\\$NAME | findstr $NAME" 2>&1 | tr -d '\r' | tail -2
