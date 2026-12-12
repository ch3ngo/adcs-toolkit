<#
W3-04-dc01-capture-auth.ps1
Wave 3: export DC-side authentication events for the attack window.

Writes into C:\lab\export\events\:
  auth-counts.txt        count per relevant event ID
  4768-*.xml            every 4768 in the window, full XML (certificate block)
  dc-system-kdc.txt     KDC 39/40/41 in the System log, or the exact reason none

Read-only. Run on DC01 as Administrator.
#>

param(
    [string]$Mac,
    [datetime]$StartTime = (Get-Date).AddHours(-4),
    [string]$OutDir = 'C:\lab\export\events'
)

$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$end = Get-Date
$lines = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $lines.Add($s) }

L "=== DC01 auth events, window $($StartTime.ToString('dd/MM/yyyy HH:mm:ss')) to $($end.ToString('dd/MM/yyyy HH:mm:ss')) ==="

foreach ($id in 4768, 4769, 4770, 4771, 4648, 4624, 5136, 4662) {
    try {
        $ev = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$id; StartTime=$StartTime; EndTime=$end} -ErrorAction Stop
        L ("{0}: {1}" -f $id, @($ev).Count)
    } catch { L ("{0}: 0" -f $id) }
}

# 4768 with certificate information. On this build (20348.587) the certificate
# fields are flat EventData names: CertIssuerName, CertSerialNumber,
# CertThumbprint, and PreAuthType=16 marks PKINIT. There is no nested
# <CertificateInformation> element, which is how the rendered message presents it.
try {
    $t = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4768; StartTime=$StartTime; EndTime=$end} -ErrorAction Stop
    $i = 0
    foreach ($e in $t) {
        $i++
        $xml = $e.ToXml()
        if ($xml -match 'CertSerialNumber') {
            $xml | Set-Content -Path (Join-Path $OutDir ("4768-{0:D2}-pkinit.xml" -f $i)) -Encoding UTF8
            L ("4768 #{0}: CertSerialNumber present, TargetUserName={1}" -f $i, $e.Properties[0].Value)
        }
    }
    L ("4768 total with CertSerialNumber: {0}" -f @($t | Where-Object { $_.ToXml() -match 'CertSerialNumber' }).Count)
} catch { L '4768: none' }

# KDC events 39/40/41 in the System log
$kdc = New-Object System.Collections.Generic.List[string]
$kdc.Add('=== KDC 39/40/41 in System log, last 24 hours ===')
try {
    $ev = Get-WinEvent -FilterHashtable @{LogName='System'; Id=39,40,41; StartTime=(Get-Date).AddHours(-24)} -ErrorAction Stop
    foreach ($e in $ev) { $kdc.Add("$($e.TimeCreated) id=$($e.Id) $($e.Message)") }
    $kdc.Add("count=$( @($ev).Count )")
} catch {
    $kdc.Add("none: $($_.Exception.Message)")
}
$kdc | Set-Content -Path (Join-Path $OutDir 'dc-system-kdc.txt') -Encoding UTF8

$lines | Set-Content -Path (Join-Path $OutDir 'auth-counts.txt') -Encoding UTF8
$lines | ForEach-Object { Write-Host $_ }
Write-Host 'RESULT: DC_AUTH_EVENTS_DONE'
