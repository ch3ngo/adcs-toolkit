$ErrorActionPreference='Continue'
$since=(Get-Date).AddHours(-2)
$e = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5058; StartTime=$since} -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $e) { Write-Host 'no 5058'; exit 1 }
Write-Host ("capturing record {0} at {1}" -f $e.RecordId, $e.TimeCreated)
New-Item -ItemType Directory -Force C:\lab\fixtures | Out-Null
& C:\lab\detections\scripts\Convert-AdcsEventToFixture.ps1 -RecordId $e.RecordId -Rule adcs_ca_key_backup -Kind positive -OutFile C:\lab\fixtures\adcs_ca_key_backup-positive.json 2>&1 | Select-Object -Last 3
& C:\lab\detections\scripts\Convert-AdcsEventToFixture.ps1 -RecordId $e.RecordId -Rule adcs_ca_key_backup -Kind negative -OutFile C:\lab\fixtures\adcs_ca_key_backup-negative.json 2>&1 | Select-Object -Last 2
Get-Content C:\lab\fixtures\adcs_ca_key_backup-positive.json | Write-Host
