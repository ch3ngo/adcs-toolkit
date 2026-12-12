<#
2C-35-watch-servicing.ps1
Wave 2C-rest: one-line-per-minute watcher for a CU install. Started by
2C-34-servicing-install.ps1 in its own process; exits when the stop file
C:\lab\logs\watch-<tag>.stop appears.

Each line: time, CBS.log size in KB, scratch dir MB, disk queue, the CPU seconds
of the servicing processes, and the last CBS line (truncated). That is the
evidence the fix plan asks for: it separates "slow" (sizes and CPU moving) from
"stalled" (nothing moving).

Run as SYSTEM.
#>

param(
    [string]$Tag = 'servicing',
    [string]$Scratch = 'C:\scratch',
    [int]$IntervalSeconds = 60
)

$log = "C:\lab\logs\watch-$Tag.log"
$stop = "C:\lab\logs\watch-$Tag.stop"
New-Item -ItemType Directory -Force -Path 'C:\lab\logs' | Out-Null
Remove-Item $stop -Force -ErrorAction SilentlyContinue
Set-Content -Path $log -Value ("{0} watcher start tag={1} scratch={2}" -f (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'), $Tag, $Scratch)

while (-not (Test-Path $stop)) {
    $cbs = Get-Item 'C:\Windows\Logs\CBS\CBS.log' -ErrorAction SilentlyContinue
    $cbsKb = if ($cbs) { [int]($cbs.Length / 1KB) } else { -1 }
    $scrMb = 0
    if (Test-Path $Scratch) {
        $scrMb = [int](((Get-ChildItem $Scratch -Recurse -File -ErrorAction SilentlyContinue |
            Measure-Object Length -Sum).Sum) / 1MB)
    }
    $dq = -1
    try {
        $dq = [math]::Round((Get-Counter '\PhysicalDisk(_Total)\Current Disk Queue Length' -ErrorAction Stop).
            CounterSamples[0].CookedValue, 1)
    } catch { }
    $procs = @(Get-Process TiWorker, TrustedInstaller, dism, DismHost, MsMpEng -ErrorAction SilentlyContinue |
        ForEach-Object { '{0}={1:N0}s' -f $_.Name, $_.CPU }) -join ' '
    $last = ''
    if ($cbs) {
        $tail = @(Get-Content $cbs.FullName -Tail 1 -ErrorAction SilentlyContinue)
        if ($tail.Count) { $last = $tail[0] }
    }
    if ($last.Length -gt 180) { $last = $last.Substring(0, 180) }
    $line = '{0} cbs_kb={1} scratch_mb={2} diskq={3} {4} | {5}' -f (Get-Date -Format 'HH:mm:ss'), $cbsKb, $scrMb, $dq, $procs, $last
    Add-Content -Path $log -Value $line
    Start-Sleep -Seconds $IntervalSeconds
}

Add-Content -Path $log -Value ("{0} watcher stop" -f (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
