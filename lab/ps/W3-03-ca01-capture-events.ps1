<#
W3-03-ca01-capture-events.ps1
Wave 3: export CA-side events for the attack window and dump the raw shapes.

Writes into C:\lab\export\events\:
  ca-events.csv           4886 / 4887 for certlog reconcile
  ca-events-raw.csv       one row per (EventID, DataName, Value)
  ca-event-counts.txt     count per CA event ID in the window
  4886-first.xml, 4887-first.xml, 4898-first.xml, 4899-first.xml
  ca-template-events.txt  full rendered message of 4898/4899/4900

Read-only. Run on CA01 as Administrator.
#>

param(
    [string]$Mac,
    [datetime]$StartTime = (Get-Date).AddHours(-4),
    [string]$OutDir = 'C:\lab\export\events'
)

$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$end = Get-Date
$counts = New-Object System.Collections.Generic.List[string]

$ids = 4885, 4886, 4887, 4888, 4889, 4890, 4891, 4898, 4899, 4900, 4873, 4874, 4882
foreach ($id in $ids) {
    try {
        $ev = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$id; StartTime=$StartTime; EndTime=$end} -ErrorAction Stop
        $counts.Add(("{0}: {1}" -f $id, @($ev).Count))
    } catch {
        $counts.Add(("{0}: 0" -f $id))
    }
}
$counts | Set-Content -Path "$OutDir\ca-event-counts.txt" -Encoding UTF8

# Structured export for certlog (the script is copied to C:\lab alongside this one)
if (Test-Path 'C:\lab\Export-AdcsEvents.ps1') {
    & 'C:\lab\Export-AdcsEvents.ps1' -OutDir $OutDir -StartTime $StartTime -EndTime $end -IncludeRaw
} else {
    "Export-AdcsEvents.ps1 not copied to C:\lab; skipped" | Set-Content -Path "$OutDir\ca-events.csv" -Encoding UTF8
}

# Raw shapes
foreach ($pair in @(@{Id=4886; File='4886-first.xml'}, @{Id=4887; File='4887-first.xml'},
                    @{Id=4898; File='4898-first.xml'}, @{Id=4899; File='4899-first.xml'})) {
    try {
        $e = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$pair.Id; StartTime=$StartTime; EndTime=$end} -MaxEvents 1 -ErrorAction Stop
        $e.ToXml() | Set-Content -Path (Join-Path $OutDir $pair.File) -Encoding UTF8
    } catch {
        "NOT FOUND: $($pair.Id) - $($_.Exception.Message)" | Set-Content -Path (Join-Path $OutDir $pair.File) -Encoding UTF8
    }
}

# Full rendered text of template events, which is where the flag text lives
$txt = New-Object System.Collections.Generic.List[string]
$txt.Add("=== 4898/4899/4900 rendered messages, window $($StartTime.ToString('dd/MM/yyyy HH:mm:ss')) to $($end.ToString('dd/MM/yyyy HH:mm:ss')) ===")
foreach ($id in 4898, 4899, 4900) {
    try {
        $evs = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$id; StartTime=$StartTime; EndTime=$end} -ErrorAction Stop
        foreach ($e in $evs) {
            $txt.Add("---- EventID $id RecordId $($e.RecordId) $($e.TimeCreated) ----")
            $txt.Add($e.Message)
            $txt.Add('')
        }
    } catch { $txt.Add("---- EventID $id : none ----") }
}
$txt | Set-Content -Path "$OutDir\ca-template-events.txt" -Encoding UTF8

Get-ChildItem $OutDir | Select-Object Name, Length | Format-Table -AutoSize | Out-String | Write-Host
$counts | ForEach-Object { Write-Host $_ }
Write-Host 'RESULT: CA_EVENTS_DONE'
