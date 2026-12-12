# h1-21-events.ps1 - KDC event 21, 4768/4771 and CAPI2 operational events.
#   -Minutes 30
param([int]$Minutes = 30)
$ErrorActionPreference = 'Continue'
$since = (Get-Date).AddMinutes(-$Minutes)
"=== since $($since.ToString('HH:mm:ss')) now $((Get-Date).ToString('HH:mm:ss')) ==="
"=== System: KDC 21/30 (last $Minutes min) ==="
Get-WinEvent -FilterHashtable @{LogName='System'; Id=21,30; StartTime=$since} -ErrorAction SilentlyContinue |
  Sort-Object TimeCreated | ForEach-Object {
    $m = (($_.Message -split "`r?`n") | Where-Object { $_ -match '\S' }) -join ' '
    "[$($_.TimeCreated.ToString('HH:mm:ss'))] Id=$($_.Id) provider=$($_.ProviderName) $m"
  }
"=== Security 4768/4771 ==="
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4768,4771; StartTime=$since} -ErrorAction SilentlyContinue |
  Sort-Object TimeCreated | ForEach-Object {
    $x = [xml]$_.ToXml()
    $f = @{}; $x.Event.EventData.Data | ForEach-Object { $f[$_.Name] = $_.'#text' }
    "[$($_.TimeCreated.ToString('HH:mm:ss'))] Id=$($_.Id) target=$($f.TargetUserName) status=$($f.Status) cert=$($f.CertificateSubjectName) issuer=$($f.CertificateIssuerName)"
  }
"=== CAPI2 Operational: build/chain failures (Id 30/31/32/33/34) ==="
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CAPI2/Operational'; Id=30,31,32,33,34,35,36,37; StartTime=$since} -ErrorAction SilentlyContinue |
  Sort-Object TimeCreated | ForEach-Object {
    $x = [xml]$_.ToXml()
    $f = @{}; $x.Event.EventData.Data | ForEach-Object { $f[$_.Name] = $_.'#text' }
    "[$($_.TimeCreated.ToString('HH:mm:ss'))] Id=$($_.Id) $($f['SubjectName']) :: $($f['ErrorCode']) $($f['ErrorMessage'])"
  }
"=== CAPI2 count by Id ==="
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CAPI2/Operational'; StartTime=$since} -ErrorAction SilentlyContinue |
  Group-Object Id | Sort-Object Name | ForEach-Object { "Id=$($_.Name) count=$($_.Count)" }
'~DONE'
