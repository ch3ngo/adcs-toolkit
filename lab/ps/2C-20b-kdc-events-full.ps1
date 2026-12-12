<#
2C-20b-kdc-events-full.ps1
Wave 2C-rest: KDC certificate-mapping events, System log AND the
Microsoft-Windows-Kerberos-Key-Distribution-Center/Operational channel.

The wave 2C probe read only the System log and reported that the provider
"writes no events to any of the specified logs". This script checks whether the
Operational channel exists and whether it is enabled, enables it when it is
disabled (and records the before/after), then queries 39/40/41 (mapping
decisions) and 21 (certificate trust failure) in both logs.

Read-only apart from enabling the channel. Run on DC01.
Writes C:\lab\export\2C-kdc-<tag>.txt
#>

param(
    [int]$WindowMinutes = 15,
    [string]$Tag = 'probe',
    [switch]$EnableChannel
)

$ErrorActionPreference = 'Continue'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
function Section { param([string]$s) Say ''; Say "=== $s ===" }
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null

$channel = 'Microsoft-Windows-Kerberos-Key-Distribution-Center/Operational'
$start = (Get-Date).AddMinutes(-1 * $WindowMinutes)
Section 'HOST'
Say ("host={0} tag={1} time={2}" -f $env:COMPUTERNAME, $Tag, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Say ("window_start={0}" -f $start.ToString('dd/MM/yyyy HH:mm:ss'))

Section 'MAPPING VALUES'
foreach ($pair in @(
        @{ p = 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc'; n = 'StrongCertificateBindingEnforcement' },
        @{ p = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel'; n = 'CertificateMappingMethods' })) {
    $v = (Get-ItemProperty -Path $pair.p -Name $pair.n -ErrorAction SilentlyContinue).($pair.n)
    if ($null -eq $v) { Say ("{0}=ABSENT" -f $pair.n) } else { Say ("{0}={1}" -f $pair.n, $v) }
}

Section 'OPERATIONAL CHANNEL'
$exists = $false
try {
    $ch = Get-WinEvent -ListLog $channel -ErrorAction Stop
    $exists = $true
    $maxKb = [int]($ch.MaximumSizeInBytes / 1KB)
    Say ("channel_exists=True enabled={0} record_count={1} max_size_kb={2}" -f $ch.IsEnabled, $ch.RecordCount, $maxKb)
} catch {
    Say ("channel_exists=False note={0}" -f $_.Exception.Message)
}
if ($exists -and -not $ch.IsEnabled -and $EnableChannel) {
    Say 'channel disabled, enabling (wevtutil sl <channel> /e:true)'
    & wevtutil.exe sl $channel /e:true 2>&1 | ForEach-Object { Say ("| " + $_) }
    $ch2 = Get-WinEvent -ListLog $channel -ErrorAction SilentlyContinue
    Say ("channel_after enabled={0}" -f $ch2.IsEnabled)
}
Say '--- providers matching Kerberos ---'
& wevtutil.exe ep /ge:true /f:text 2>&1 | Select-String -Pattern 'Kerberos' | ForEach-Object { Say $_.Line }

function Dump-Events {
    param([string]$LogName, [int[]]$Ids)
    Section "EVENTS $LogName ids=$($Ids -join ',')"
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{
                LogName = $LogName; StartTime = $start; Id = $Ids
            } -ErrorAction Stop)
        Say ("event_count={0}" -f $ev.Count)
        foreach ($e in ($ev | Sort-Object TimeCreated)) {
            Say ("--- id={0} level={1} time={2} provider={3} ---" -f $e.Id, $e.LevelDisplayName, $e.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'), $e.ProviderName)
            Say (($e.Message -replace "`r?`n", ' ').Trim())
        }
    } catch {
        Say ("event_count=0 query_note={0}" -f $_.Exception.Message)
    }
}

Dump-Events -LogName 'System' -Ids @(39, 40, 41)
if ($exists) { Dump-Events -LogName $channel -Ids @(39, 40, 41) }
Dump-Events -LogName 'System' -Ids @(21)
if ($exists) { Dump-Events -LogName $channel -Ids @(21) }

Section 'ALL OPERATIONAL EVENTS IN WINDOW (last 40, any id)'
if ($exists) {
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $channel; StartTime = $start } -ErrorAction Stop |
            Sort-Object TimeCreated | Select-Object -Last 40)
        Say ("count={0}" -f $ev.Count)
        foreach ($e in $ev) {
            Say ("id={0} time={1} {2}" -f $e.Id, $e.TimeCreated.ToString('HH:mm:ss'), (($e.Message -replace "`r?`n", ' ')).Substring(0, [Math]::Min(220, ($e.Message -replace "`r?`n", ' ').Length)))
        }
    } catch { Say ("note={0}" -f $_.Exception.Message) }
}

$out = "C:\lab\export\2C-kdc-$Tag.txt"
$report | Set-Content -Path $out -Encoding UTF8
Say "WROTE $out"
