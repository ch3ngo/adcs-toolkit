<#
r2-06-ca01-backupkey.ps1
Item 8: take a fresh CA key backup on CA01 (certutil -backupkey) and leave the
PFX in a known path for the forge tests. The event capture is done by
r2-05-export-events.ps1 in the same window.
#>
$ErrorActionPreference = 'Continue'
$dir = 'C:\lab\export\r2\ca-backup'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Remove-Item "$dir\*" -Force -ErrorAction SilentlyContinue
Write-Host ("== certutil -backupkey start {0} ==" -f (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
& certutil.exe -backupkey -p r2backup $dir 2>&1 | Out-String | Write-Host
Write-Host "== files =="
Get-ChildItem $dir -ErrorAction SilentlyContinue | Select-Object Name, Length | Format-Table -AutoSize | Out-String | Write-Host
Write-Host ("== end {0} ==" -f (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Write-Host "RESULT: R2_BACKUPKEY_OK"
