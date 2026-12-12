$ErrorActionPreference='Continue'
$since=(Get-Date).AddHours(-3)
$e = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5136; StartTime=$since} -ErrorAction SilentlyContinue |
     Where-Object { $_.Message -match 'msDS-KeyCredentialLink' } | Select-Object -First 1
if (-not $e) { Write-Host 'no 5136 msDS-KeyCredentialLink'; exit 1 }
Write-Host ("capturing record {0} at {1}" -f $e.RecordId, $e.TimeCreated)
New-Item -ItemType Directory -Force C:\lab\fixtures | Out-Null
& C:\lab\detections\scripts\Convert-AdcsEventToFixture.ps1 -RecordId $e.RecordId -Rule adcs_shadow_credentials_keycredentiallink -Kind positive -OutFile C:\lab\fixtures\adcs_shadow_positive.json 2>&1 | Select-Object -Last 3
Get-Content C:\lab\fixtures\adcs_shadow_positive.json | Write-Host
