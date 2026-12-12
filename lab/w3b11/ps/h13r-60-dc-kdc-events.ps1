<#
h13r-60-dc-kdc-events.ps1  (run on DC01)
The KDC's own verdict on the post-purge attempts: event 21 text (chain status)
and the 4768 rows for the same window. Proves the KDC performs the revocation
check and fails it with "revoked", not "offline".
#>
$ErrorActionPreference='Continue'
$o='C:\lab\out\h13r-dc-kdc-events.txt'
New-Item -ItemType Directory -Force 'C:\lab\out' | Out-Null
Remove-Item $o -ErrorAction SilentlyContinue
"=== KDC events $(Get-Date -Format o) ===" | Out-File $o -Encoding utf8
'--- System event 21 (last 25 min) ---' | Out-File $o -Append -Encoding utf8
Get-WinEvent -FilterHashtable @{LogName='System'; Id=21; StartTime=(Get-Date).AddMinutes(-25)} -ErrorAction SilentlyContinue |
  ForEach-Object { ("{0} :: {1}" -f $_.TimeCreated, ($_.Message -replace "`r?`n",' ')) | Out-File $o -Append -Encoding utf8 }
'--- Security 4768 PKINIT rows (last 25 min), status ---' | Out-File $o -Append -Encoding utf8
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4768; StartTime=(Get-Date).AddMinutes(-25)} -ErrorAction SilentlyContinue |
  ForEach-Object {
    $x=[xml]$_.ToXml(); $d=@{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name]=$_.'#text' }
    if ($d['PreAuthType'] -ne '2') { ("{0} USER {1} PREAUTH {2} STATUS {3} IP {4}" -f $_.TimeCreated,$d['TargetUserName'],$d['PreAuthType'],$d['Status'],$d['IpAddress']) | Out-File $o -Append -Encoding utf8 }
  }
'--- Security 4771 failures (last 25 min) ---' | Out-File $o -Append -Encoding utf8
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4771; StartTime=(Get-Date).AddMinutes(-25)} -ErrorAction SilentlyContinue |
  ForEach-Object { $x=[xml]$_.ToXml(); $d=@{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name]=$_.'#text' }; ("{0} USER {1} STATUS {2} FAILCODE {3}" -f $_.TimeCreated,$d['TargetUserName'],$d['Status'],$d['FailureCode']) | Out-File $o -Append -Encoding utf8 }
'RESULT: H13R_DC_KDC_EVENTS_OK' | Out-File $o -Append -Encoding utf8
Get-Content $o
