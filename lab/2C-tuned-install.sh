#!/usr/bin/env bash
# 2C-tuned-install.sh - install one cumulative update on ONE guest with the
# NEM tuning (1 vCPU, paravirt hyperv, large pages off), no guestcontrol while
# servicing runs, then verify, restore the original VM settings and snapshot.
#
# Usage: ./2C-tuned-install.sh <VM> <parent-snapshot> <KB> <msu-file> <UBR> <branch>
# Example: ./2C-tuned-install.sh ESC-DC01 esc-full KB5013944 windows10.0-kb5013944-x64_....msu 707 patched-0707
#
# Evidence: evidence/02-config/2C/<branch>/ and /tmp/adcs-lab/2ct/.
set -uo pipefail
cd "$(dirname "$0")"
source ./00-lab-vars.sh

VM="${1:?VM}"; PARENT="${2:?parent}"; KB="${3:?KB}"; MSU="${4:?msu}"; UBR="${5:?UBR}"; BR="${6:?branch}"
EVID="/opt/adcs-lab/evidence/02-config/2C/${BR}"
RUN=/tmp/adcs-lab/2ct
mkdir -p "$EVID" "$RUN"
LOG="$RUN/${VM}-${BR}.log"
: > "$LOG"
say() { printf '[%s] %s\n' "$(date '+%d/%m/%Y %H:%M:%S')" "$*" | tee -a "$LOG"; }

vm_state() { "$VBM" showvminfo "$VM" --machinereadable 2>/dev/null | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }
set_tuning() { "$VBM" modifyvm "$VM" --cpus 1 --paravirtprovider hyperv --large-pages off; }
set_normal() { "$VBM" modifyvm "$VM" --cpus 2 --paravirtprovider default --large-pages on; }

gc() {
    "$VBM" guestcontrol "$VM" run \
        --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
        --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        --wait-stdout --wait-stderr --timeout "${1:-120000}" \
        -- -NoProfile -NonInteractive -ExecutionPolicy Bypass "${@:2}" 2>&1 | tr -d '\r'
}

wait_guest() {
    local deadline=$(( $(date +%s) + ${1:-1200} ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        if "$VBM" guestcontrol "$VM" run --exe 'C:\Windows\System32\cmd.exe' \
             --username "$ADMIN_USER" --password "$ADMIN_PASS" \
             --wait-stdout --timeout 20000 -- /c echo GUEST_READY 2>/dev/null \
             | tr -d '\r' | grep -q GUEST_READY; then return 0; fi
        sleep 15
    done
    return 1
}

shutdown_guest() {
    gc 60000 -Command "Stop-Computer -Force" >/dev/null 2>&1 || true
    local deadline=$(( $(date +%s) + 300 ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        [ "$(vm_state)" = "poweroff" ] && return 0
        sleep 5
    done
    "$VBM" controlvm "$VM" poweroff >/dev/null 2>&1 || true
    sleep 5
}

say "$VM: restore $PARENT"
"$VBM" snapshot "$VM" restore "$PARENT" 2>&1 | tr -d '\r' | tail -1
# an offline snapshot of a VM that was running is restored as "saved"; the
# VM is not mutable in that state, so drop the saved state before tuning
"$VBM" discardstate "$VM" >/dev/null 2>&1 || true
[ "$(vm_state)" = "poweroff" ] || { say "$VM: state $(vm_state) after discard, refusing"; exit 1; }
say "$VM: tuning 1 vCPU / paravirt hyperv / large pages off"
if ! set_tuning; then say "$VM: modifyvm failed"; exit 1; fi
say "$VM: settings $("$VBM" showvminfo "$VM" --machinereadable | grep -E '^(cpus|paravirtprovider|largepages)=' | tr '\n' ' ')"
"$VBM" startvm "$VM" --type headless >/dev/null 2>&1 || { say "$VM: start failed"; exit 1; }
wait_guest 1200 || { say "$VM: guest never answered"; exit 1; }
say "$VM: guest ready"

for f in 2C-34-servicing-install.ps1 2C-35-watch-servicing.ps1 2C-39-online-cu.ps1 2C-40-start-online-cu.ps1 2C-11-verify-patch.ps1; do
    cp "ps/$f" "$STAGING_LINUX/$f"
    "$VBM" guestcontrol "$VM" copyto --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        "${STAGING_WIN}\\$f" "C:\\lab\\$f" >/dev/null 2>&1 || { say "$VM: copy failed $f"; exit 1; }
done
say "$VM: pre-install state"
gc 90000 -Command "(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR; Test-Path C:\lab\updates\$MSU" | tee -a "$LOG" | tail -3

VBLOG="$LAB_BASE/$VM/Logs/VBox.log"

say "$VM: start $KB ($MSU) -> UBR $UBR, tag $BR"
START=$(date +%s)
STARTED=0
for t in 1 2 3; do
    START_OUT=$(gc 60000 -Command "& 'C:\lab\2C-40-start-online-cu.ps1' -Kb '$KB' -Msu '$MSU' -Tag '$BR-$VM'")
    printf '%s\n' "$START_OUT" | tail -2 | tee -a "$LOG"
    if printf '%s' "$START_OUT" | grep -q 2C_ONLINE_TASK_STARTED; then STARTED=1; break; fi
    marker=$(gc 60000 -Command "Test-Path 'C:\lab\state\2C-started-$BR-$VM.txt'" | tr -d '\r' | tr -d ' ')
    if [ "$marker" = "True" ]; then say "$VM: start marker present"; STARTED=1; break; fi
    st=$(gc 60000 -Command "(Get-ScheduledTask -TaskName '2COnlineCU-$BR-$VM' -ErrorAction SilentlyContinue).State" | tr -d '\r' | tr -d ' ')
    if [ "$st" = "Running" ]; then say "$VM: task state=Running, treating as started"; STARTED=1; break; fi
    say "$VM: start attempt $t produced no confirmation (marker=$marker state=$st), retrying"
    sleep 20
done
[ "$STARTED" -eq 1 ] || { say "$VM: task did not start"; exit 1; }

say "$VM: servicing started, no guestcontrol until the reboot marker or 30 min"
CEIL=$(( START + 10800 ))
MARKER_CEIL=$(( START + 1800 ))
REBOOTED=0
while [ "$(date +%s)" -lt "$CEIL" ]; do
    boots=$(grep -c 'VMMDev: Guest Log: BIOS: VirtualBox' "$VBLOG" 2>/dev/null); boots=${boots:-0}
    lag=$(grep -o 'new total: [0-9 ]* ns' "$VBLOG" 2>/dev/null | tail -1 | tr -dc '0-9'); lag=${lag:-0}
    say "$VM: boots=$boots lag_ns=$lag elapsed=$(( $(date +%s) - START ))s"
    if [ "${boots:-0}" -ge 2 ]; then REBOOTED=1; break; fi
    if [ "$lag" -gt 900000000000 ] 2>/dev/null; then
        say "$VM: FREEZE SIGNATURE lag_ns=$lag"; REBOOTED=2; break
    fi
    if [ "$(date +%s)" -ge "$MARKER_CEIL" ]; then
        say "$VM: no reboot marker after 30 min, switching to UBR polls"
        break
    fi
    sleep 300
done
if [ "$REBOOTED" -eq 2 ]; then say "$VM: RESULT=FREEZE"; exit 2; fi
if [ "$REBOOTED" -eq 0 ]; then say "$VM: continuing with UBR polling"; fi

# reboot happened; poll UBR at most every 5 minutes
say "$VM: reboot seen, polling UBR every 5 min"
OK=0
while [ "$(date +%s)" -lt "$CEIL" ]; do
    u=$(gc 60000 -Command "(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR" | grep -E '^[0-9]+$' | tail -1)
    say "$VM: UBR=${u:-<no answer>} elapsed=$(( $(date +%s) - START ))s"
    if [ "${u:-}" = "$UBR" ]; then OK=1; break; fi
    sleep 300
done
ELAPSED=$(( $(date +%s) - START ))
if [ "$OK" -ne 1 ]; then say "$VM: RESULT=UBR_NOT_REACHED elapsed=${ELAPSED}s"; exit 3; fi
say "$VM: RESULT=OK ubr=$UBR elapsed=${ELAPSED}s"

# --- local verification ---
say "$VM: verify"
gc 300000 -Command "& 'C:\lab\2C-11-verify-patch.ps1' -Tag '$BR-$VM' -ExpectedUbr $UBR" | tee "$EVID/2C-verify-${VM}-${BR}.console.txt" | tail -45
"$VBM" guestcontrol "$VM" copyfrom --username "$ADMIN_USER" --password "$ADMIN_PASS" \
    "C:\\lab\\export\\2C-verify-${VM#ESC-}-${BR}-${VM}.txt" "${STAGING_WIN}\\2C-verify-${VM}-${BR}.txt" >/dev/null 2>&1 || true
cp "${STAGING_LINUX}/2C-verify-${VM}-${BR}.txt" "$EVID/" 2>/dev/null || true

# --- collect install + watch logs ---
for f in "2C-online-cu.log" "2C-svc-${KB}-ssu.log" "2C-svc-${KB}-lcu.log" "watch-${BR}-${VM}-ssu.log" "watch-${BR}-${VM}-lcu.log"; do
    "$VBM" guestcontrol "$VM" copyfrom --username "$ADMIN_USER" --password "$ADMIN_PASS" \
        "C:\\lab\\logs\\$f" "${STAGING_WIN}\\${VM}-${BR}-$f" >/dev/null 2>&1 \
        && cp "${STAGING_LINUX}/${VM}-${BR}-$f" "$EVID/" 2>/dev/null || true
done
grep -E 'Giving up catch-up|Flatlined|NEMR3Init' "$VBLOG" > "$EVID/${VM}-${BR}-vbox-lag.txt" 2>/dev/null || true

# --- back to normal settings and snapshot ---
shutdown_guest
say "$VM: power state $(vm_state)"
set_normal
"$VBM" modifyvm "$VM" --cpus 2 --paravirtprovider default --large-pages on
say "$VM: settings restored: $("$VBM" showvminfo "$VM" --machinereadable | grep -E '^(cpus|paravirtprovider|largepages)=' | tr '\n' ' ')"
say "$VM: snapshot $BR"
"$VBM" snapshot "$VM" take "$BR" --description "2C-tuned: $KB UBR $UBR, 1 vCPU/paravirt hyperv during install, settings restored" 2>&1 | tr -d '\r' | tail -2
"$VBM" snapshot "$VM" list --machinereadable | grep -E 'CurrentSnapshotName|SnapshotName="'"$BR"'"' | tail -2
say "$VM: DONE branch=$BR elapsed=${ELAPSED}s"
{
  echo "branch=$BR vm=$VM kb=$KB ubr=$UBR"
  echo "install_elapsed_seconds=$ELAPSED"
  grep -E 'Giving up catch-up|Flatlined' "$VBLOG" 2>/dev/null || echo "no catch-up/flatline lines"
} > "$EVID/${VM}-${BR}-timing.txt"
