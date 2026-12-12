<#
W3B-07-dc01-events.ps1
Wave 3 block 2: export the DC-side directory and authentication events for the
ESC4 and ESC5 attack windows.

  events/5136-all.csv           every 5136 in the window (flattened)
  events/5136-pki.txt           the 5136 rows whose DN is a PKI object or the CA computer, rendered
  events/5136-first-<n>.xml     full XML for the first PKI-object 5136 events
  events/4768-pkinit.xml        every 4768 with certificate fields in the window
  events/4768-summary.txt       time, account, issuer, serial, preauth
  events/counts.txt             per-ID counts

Read-only. Run on DC01 as Administrator.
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

L "=== DC01 events, guest local window $($start.ToString('dd/MM/yyyy HH:mm:ss')) to $($end.ToString('dd/MM/yyyy HH:mm:ss')) ==="

$counts = @()
foreach ($id in 4624, 4662, 4742, 4738, 4768, 4769, 4770, 5136, 5137, 5141) {
    try {
        $n = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$id; StartTime=$start; EndTime=$end} -ErrorAction Stop).Count
    } catch { $n = 0 }
    $counts += ("{0}: {1}" -f $id, $n)
}
$counts | Set-Content -Path "$OutDir\counts.txt" -Encoding UTF8
$counts | ForEach-Object { L $_ }

# ---- 5136 ------------------------------------------------------------------
$rows = New-Object System.Collections.Generic.List[object]
try {
    $evts = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5136; StartTime=$start; EndTime=$end} -ErrorAction Stop
    foreach ($e in $evts) {
        $x = [xml]$e.ToXml()
        $d = @{}
        $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        $rows.Add([pscustomobject]@{
            Time     = $e.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss')
            RecordId = $e.RecordId
            ObjectDN = $d['ObjectDN']
            Class    = $d['ObjectClass']
            Attribute= $d['AttributeLDAPDisplayName']
            Value    = $d['AttributeValue']
            Operation= $d['OperationType']
            Subject  = ("{0}\{1}" -f $d['SubjectDomainName'], $d['SubjectUserName'])
        })
    }
} catch { L "no 5136 events: $($_.Exception.Message)" }

$rows | Export-Csv -Path "$OutDir\5136-all.csv" -NoTypeInformation -Encoding UTF8

$pki = $rows | Where-Object {
    $_.ObjectDN -match 'CN=NTAuthCertificates|CN=Enrollment Services|CN=Certificate Templates|CN=Certification Authorities|CN=AI[A]|CN=CDP|CN=KRA|CN=CA01,CN=Computers'
}
$pkiLines = New-Object System.Collections.Generic.List[string]
$pkiLines.Add("=== PKI-object and CA-computer 5136 events in the window ($($pki.Count) rows) ===")
foreach ($r in $pki) {
    $v = $r.Value
    if ($null -ne $v -and $v.Length -gt 160) { $v = $v.Substring(0,160) + '...' }
    $pkiLines.Add(("{0} rec={1} attr={2} op={3} subject={4}`n    DN={5}`n    value={6}" -f `
        $r.Time, $r.RecordId, $r.Attribute, $r.Operation, $r.Subject, $r.ObjectDN, $v))
}
$pkiLines | Set-Content -Path "$OutDir\5136-pki.txt" -Encoding UTF8

# full XML for the first few PKI-object events
$i = 0
foreach ($r in ($pki | Select-Object -First 12)) {
    $i++
    try {
        $e = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5136} -MaxEvents 5000 -ErrorAction Stop |
             Where-Object { $_.RecordId -eq $r.RecordId } | Select-Object -First 1
        if ($e) { $e.ToXml() | Set-Content -Path ("$OutDir\5136-first-{0:D2}.xml" -f $i) -Encoding UTF8 }
    } catch {}
}

# ---- 4768 ------------------------------------------------------------------
$sum = New-Object System.Collections.Generic.List[string]
$j = 0
try {
    $k = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4768; StartTime=$start; EndTime=$end} -ErrorAction Stop
    foreach ($e in $k) {
        $x = [xml]$e.ToXml()
        $d = @{}
        $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        if ($d.ContainsKey('CertSerialNumber') -and $d['CertSerialNumber']) {
            $j++
            $sum.Add(("{0} rec={1} account={2}\{3} preauth={4} issuer={5} serial={6}" -f `
                $e.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'), $e.RecordId, $d['TargetDomainName'],
                $d['TargetUserName'], $d['PreAuthType'], $d['CertIssuerName'], $d['CertSerialNumber']))
            if ($j -le 8) { $e.ToXml() | Set-Content -Path ("$OutDir\4768-pkinit-{0:D2}.xml" -f $j) -Encoding UTF8 }
        }
    }
} catch { $sum.Add("no 4768 events: $($_.Exception.Message)") }
$sum | Set-Content -Path "$OutDir\4768-cert-summary.txt" -Encoding UTF8
$sum | ForEach-Object { L $_ }

$lines | Set-Content -Path "$OutDir\dc-events-index.txt" -Encoding UTF8
Write-Host 'RESULT: DC_EVENTS_DONE'
