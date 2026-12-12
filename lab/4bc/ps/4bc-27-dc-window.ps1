<#
4bc-27-dc-window.ps1
Block 4bc row 27: re-export the DC01 Security log over the original ESC10
attack window (absolute times, not "last N minutes"), and report the log span
so a rolled-off window is visible instead of silently empty.

Run on DC01. Writes C:\lab\export\4bc-sec-<tag>.txt (counts) and
C:\lab\export\4bc-sec-<tag>.xml (full event XML).
#>
param(
    [string]$Start = '02/12/2026 01:39:00',
    [string]$End   = '02/12/2026 01:52:00',
    [string]$Tag   = '4bc27'
)
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null
$s = [datetime]::ParseExact($Start, 'dd/MM/yyyy HH:mm:ss', $null)
$e = [datetime]::ParseExact($End,   'dd/MM/yyyy HH:mm:ss', $null)
$out = "C:\lab\export\4bc-sec-$Tag.txt"
$xml = "C:\lab\export\4bc-sec-$Tag.xml"
"host=$env:COMPUTERNAME window=$Start..$End exported=$(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')" | Set-Content $out -Encoding UTF8
"<events window=`"$Start..$End`">" | Set-Content $xml -Encoding UTF8
foreach ($spec in @(@('oldest', $null), @('newest', $null))) {
    try {
        $ev = Get-WinEvent -LogName Security -Oldest -MaxEvents 1 -ErrorAction Stop
        "log_oldest=$($ev.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'))" | Add-Content $out -Encoding UTF8
        $ev2 = Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop
        "log_newest=$($ev2.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'))" | Add-Content $out -Encoding UTF8
    } catch { "log_span_error=$($_.Exception.Message)" | Add-Content $out -Encoding UTF8 }
    break
}
foreach ($id in @(4624, 4625, 4648, 4662, 4768, 4769, 4776, 5136, 4886, 4887)) {
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $id; StartTime = $s; EndTime = $e } -ErrorAction Stop)
        "id=$id count=$($ev.Count)" | Add-Content $out -Encoding UTF8
        foreach ($x in $ev) { $x.ToXml() | Add-Content $xml -Encoding UTF8 }
    } catch { "id=$id count=0 note=$($_.Exception.Message)" | Add-Content $out -Encoding UTF8 }
}
"</events>" | Add-Content $xml -Encoding UTF8
Write-Host "WROTE $out"
Write-Host "WROTE $xml"
