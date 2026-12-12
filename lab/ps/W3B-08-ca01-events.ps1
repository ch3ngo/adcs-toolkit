<#
W3B-08-ca01-events.ps1
Wave 3 block 2: export the CA-side events for the ESC4 and ESC5 windows.

  events/ca-counts.txt        per-ID counts
  events/4899-4900.txt        rendered messages with timestamps for every 4899/4900/4898
  events/4899-first.xml etc   full XML for the first of each
  events/ca-template-timeline.txt  chronological 4898/4899/4900 with the DN and the changed attributes
  events/backup-7045.txt      System 7045 service-install events (certipy ca -backup)

Read-only. Run on CA01 as Administrator.
#>

param(
    [string]$Mac,
    [int]$Hours = 2,
    [string]$OutDir = 'C:\lab\export\events'
)

$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$start = (Get-Date).AddHours(-$Hours)
$end = Get-Date
$lines = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $lines.Add($s); Write-Host $s }

L "=== CA01 events, guest local window $($start.ToString('dd/MM/yyyy HH:mm:ss')) to $($end.ToString('dd/MM/yyyy HH:mm:ss')) ==="

$counts = @()
foreach ($id in 4873, 4874, 4875, 4876, 4877, 4882, 4885, 4886, 4887, 4888, 4889, 4890, 4891, 4892, 4896, 4898, 4899, 4900) {
    try { $n = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$id; StartTime=$start; EndTime=$end} -ErrorAction Stop).Count }
    catch { $n = 0 }
    $counts += ("{0}: {1}" -f $id, $n)
}
$counts | Set-Content -Path "$OutDir\ca-counts.txt" -Encoding UTF8
$counts | ForEach-Object { L $_ }

# ---- 4898 / 4899 / 4900 timeline -------------------------------------------
$tl = New-Object System.Collections.Generic.List[string]
foreach ($pair in @(@{Id=4898;Tag='template LOADED'}, @{Id=4899;Tag='template UPDATED'}, @{Id=4900;Tag='template SECURITY UPDATED'})) {
    try {
        $evts = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$pair.Id; StartTime=$start; EndTime=$end} -ErrorAction Stop
    } catch { $tl.Add(("{0} {1}: 0 events" -f $pair.Id, $pair.Tag)); continue }
    $n = 0
    foreach ($e in $evts) {
        $n++
        $x = [xml]$e.ToXml()
        $d = @{}
        $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        $tl.Add(("{0} rec={1} {2} : {3} [{4}]" -f $e.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'), $e.RecordId,
                 $pair.Id, $pair.Tag, $d['TemplateName']))
        if ($n -le 3) {
            $e.ToXml() | Set-Content -Path ("$OutDir\{0}-{1}.xml" -f $pair.Id, $n) -Encoding UTF8
            $msg = $e.Message
            if ($msg.Length -gt 4000) { $msg = $msg.Substring(0,4000) + "`n[truncated]" }
            $tl.Add("    message: " + ($msg -replace "`r?`n", " | "))
        }
    }
    $tl.Add(("{0} {1}: {2} events" -f $pair.Id, $pair.Tag, $n))
}
$tl | Set-Content -Path "$OutDir\ca-template-timeline.txt" -Encoding UTF8

# ---- issued / denied requests (4886/4887/4888) -----------------------------
$req = New-Object System.Collections.Generic.List[string]
foreach ($id in 4886, 4887, 4888) {
    try { $evts = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$id; StartTime=$start; EndTime=$end} -ErrorAction Stop }
    catch { $req.Add(("{0}: 0" -f $id)); continue }
    $req.Add(("{0}: {1} events" -f $id, @($evts).Count))
    foreach ($e in @($evts | Select-Object -First 6)) {
        $x = [xml]$e.ToXml()
        $d = @{}
        $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        $req.Add(("  {0} rec={1} reqid={2} user={3} attrs={4} subject={5} template={6}" -f `
            $e.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'), $e.RecordId, $d['RequestId'], $d['Requester'],
            ($d['Attributes'] -replace "`r?`n",'\n'), $d['SubjectName'], $d['CertificateTemplate']))
    }
}
$req | Set-Content -Path "$OutDir\ca-requests.txt" -Encoding UTF8

# ---- 7045 service installs (CA01 backup service) ---------------------------
try {
    $svc = Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045; StartTime=$start; EndTime=$end} -ErrorAction Stop
    $svcOut = foreach ($e in $svc) {
        $x = [xml]$e.ToXml()
        $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        "{0} name={1} image={2}" -f $e.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'), $d['ServiceName'], $d['ImagePath']
    }
    $svcOut | Set-Content -Path "$OutDir\backup-7045.txt" -Encoding UTF8
} catch { 'no 7045 events' | Set-Content -Path "$OutDir\backup-7045.txt" -Encoding UTF8 }

$lines | Set-Content -Path "$OutDir\ca-events-index.txt" -Encoding UTF8
Write-Host 'RESULT: CA_EVENTS_DONE'
