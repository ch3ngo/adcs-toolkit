#!/usr/bin/env bash
# windows-tools.sh - put the Windows-side AD CS tooling on CA01 and SRV01 under C:\tools.
#
# Sources (all publicly available):
#   Certify.exe   compiled GhostPack build from Flangvik/SharpCollection (NetFramework_4.7_Any)
#   Rubeus.exe    same source, same folder
#   Locksmith     TrimarcJake/Locksmith main branch zip (PowerShell module, source)
#   PSPKIAudit    GhostPack/PSPKIAudit main branch zip (PowerShell source)
#
# Why the binaries come through Kali and not through the host:
#   Windows Defender on the host quarantines GhostPack binaries as soon as they
#   are written to C:, so VBoxManage cannot read them for guestcontrol copyto
#   (VERR_UNRESOLVED_ERROR, then the file is gone). The Kali VM has no Defender,
#   so it downloads the binaries and serves them over HTTP, and the guests pull
#   them with Invoke-WebRequest. The guests also need Defender real-time
#   monitoring off and C:\tools excluded, otherwise they quarantine the tools.
#
# Re-runnable: existing files are overwritten.
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh

KALI_IP="${KALI_IP:-10.0.1.154}"
SC_BASE='https://raw.githubusercontent.com/Flangvik/SharpCollection/master/NetFramework_4.7_Any'
TOOLS_STAGE="${LAB_BASE}/staging/tools"
ASKPASS='/tmp/adcs-lab/askpass.sh'
mkdir -p "$TOOLS_STAGE"
printf '#!/bin/sh\necho kali\n' > "$ASKPASS"; chmod +x "$ASKPASS"

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

kali() {
    SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force \
    setsid ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=10 -o LogLevel=ERROR "kali@${KALI_IP}" "$@"
}

win() {  # win <vm> <powershell command>
    local vm="$1"; shift
    retry_vm "$vm" 3 "$VBM" guestcontrol "$vm" run \
        --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
        --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        --wait-stdout --wait-stderr --timeout 300000 -- -NoProfile -Command "$*"
}

retry_vm() {
    local vm="$1" tries="$2"; shift 2
    local i out
    for i in $(seq 1 "$tries"); do
        out=$("$@" 2>&1 | tr -d '\r')
        if [ -n "$out" ] && ! printf '%s' "$out" | grep -q "Error starting guest session"; then
            printf '%s\n' "$out"; return 0
        fi
        sleep 20
    done
    return 1
}

log "--- 1. stage the PowerShell tools on the host (zips only, Defender tolerates them) ---"
for pair in "Locksmith-main.zip|https://github.com/TrimarcJake/Locksmith/archive/refs/heads/main.zip" \
            "PSPKIAudit-main.zip|https://github.com/GhostPack/PSPKIAudit/archive/refs/heads/main.zip"; do
    f="${pair%%|*}"; u="${pair#*|}"
    if [ -s "$TOOLS_STAGE/$f" ]; then log "have $f"; else
        log "download $f"; curl -fsSL --retry 3 --max-time 300 -o "$TOOLS_STAGE/$f" "$u" || log "FAILED $f"
    fi
done

log "--- 2. Kali: download the binaries and serve them ---"
kali "mkdir -p /tmp/tools && cd /tmp/tools && for f in Certify.exe Rubeus.exe; do [ -s \$f ] || curl -fsSL -o \$f '${SC_BASE}/'\$f; done; ls -l /tmp/tools" | tail -4
kali "echo kali | sudo -S systemctl stop toolhttp 2>/dev/null; echo kali | sudo -S systemd-run --unit=toolhttp /usr/bin/python3 -m http.server 8080 --directory /tmp/tools 2>&1 | tail -1; sleep 2; curl -s -o /dev/null -w 'kali_http=%{http_code}\n' http://127.0.0.1:8080/Certify.exe"

for vm in "$CA01_NAME" "$SRV01_NAME"; do
    log "--- 3. $vm: C:\\tools ---"
    win "$vm" "New-Item -ItemType Directory -Force -Path 'C:\tools' | Out-Null; Set-MpPreference -DisableRealtimeMonitoring \$true -ErrorAction SilentlyContinue; Add-MpPreference -ExclusionPath 'C:\tools' -ErrorAction SilentlyContinue; 'tools dir ready'" | tail -2

    for f in Certify.exe Rubeus.exe; do
        win "$vm" "\$ProgressPreference='SilentlyContinue'; Invoke-WebRequest -Uri 'http://10.0.0.50:8080/${f}' -OutFile 'C:\tools\\${f}' -TimeoutSec 120; 'got ${f} ' + (Get-Item 'C:\tools\\${f}').Length" | tail -1
    done

    for f in Locksmith-main.zip PSPKIAudit-main.zip; do
        [ -s "$TOOLS_STAGE/$f" ] || continue
        "$VBM" guestcontrol "$vm" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
            "${TOOLS_STAGE_WIN}\\$f" "C:\\tools\\$f" 2>&1 | tr -d '\r' | tail -1
    done

    win "$vm" "\$ErrorActionPreference='SilentlyContinue'; Get-ChildItem C:\tools -File | Unblock-File; Expand-Archive -Path C:\tools\Locksmith-main.zip -DestinationPath C:\tools\Locksmith -Force; Expand-Archive -Path C:\tools\PSPKIAudit-main.zip -DestinationPath C:\tools\PSPKIAudit -Force; Get-ChildItem C:\tools | Select-Object Name,Length | Format-Table -AutoSize | Out-String -Width 100" | tail -12
done

log "done"
