<#
r2-12-dc01-ntauth-poll.ps1
Poll the DC local NTAuth store while the autoenrollment policy is enabled.
Stops early if the local count changes. Writes one line per cycle.
  -Minutes 20 -Interval 30
#>
param([int]$Minutes = 20, [int]$Interval = 30, [string]$Tag = 'autoenroll')
$ErrorActionPreference = 'Continue'
$key = 'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuth\Certificates'
$out = "C:\lab\export\r2\12-ntauth-poll-$Tag.txt"
New-Item -ItemType Directory -Force -Path (Split-Path $out) | Out-Null
$start = Get-Date
$firstLocal = -1
"== poll $Tag start $($start.ToString('dd/MM/yyyy HH:mm:ss')) policy=$((Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\AutoEnrollment' -Name AEPolicy -ErrorAction SilentlyContinue).AEPolicy) ==" | Set-Content $out -Encoding UTF8
$local = @(Get-ChildItem $key -ErrorAction SilentlyContinue).Count
$firstLocal = $local
"$($start.ToString('HH:mm:ss')) LOCAL=$local AD=$((@((Get-ADObject "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$((Get-ADRootDSE).configurationNamingContext)" -Properties cACertificate).cACertificate)).Count)" | Add-Content $out
while (((Get-Date) - $start).TotalMinutes -lt $Minutes) {
    Start-Sleep -Seconds $Interval
    $local = @(Get-ChildItem $key -ErrorAction SilentlyContinue).Count
    $subs = (Get-ChildItem $key -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName }) -join ','
    $adCount = @((Get-ADObject "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$((Get-ADRootDSE).configurationNamingContext)" -Properties cACertificate).cACertificate).Count
    $line = "{0} LOCAL={1} AD={2} keys={3}" -f (Get-Date -Format 'HH:mm:ss'), $local, $adCount, $subs
    $line | Add-Content $out
    Write-Host $line
    if ($local -ne $firstLocal) { "CHANGED at $((Get-Date).ToString('HH:mm:ss'))" | Add-Content $out; break }
}
"== poll end $((Get-Date).ToString('dd/MM/yyyy HH:mm:ss')) ==" | Add-Content $out
# 4657 summary for the window
$ev = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4657; StartTime=$start.AddMinutes(-2)} -ErrorAction SilentlyContinue)
"== 4657 count=$($ev.Count) ==" | Add-Content $out
foreach ($e in $ev) {
    $x = [xml]$e.ToXml(); $d = @{}
    foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    ("{0} object={1} value={2} op={3} proc={4}" -f $e.TimeCreated.ToString('HH:mm:ss'), $d['ObjectName'], $d['ObjectValueName'], $d['OperationType'], $d['ProcessName']) | Add-Content $out
}
Write-Host "RESULT: R2_POLL_DONE"
