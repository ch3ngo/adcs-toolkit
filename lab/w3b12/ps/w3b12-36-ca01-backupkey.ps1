<#
w3b12-36-ca01-backupkey.ps1
Item 39 (b): certutil -backupkey (the classic CA key backup), then dump
5058/5061 with the process, operation and key fields.
#>
$ErrorActionPreference = 'Continue'
$dir = 'C:\lab\export\r1\ca-backup-certutil'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Remove-Item "$dir\*" -Force -ErrorAction SilentlyContinue
Write-Host ("== certutil -backupkey : {0} ==" -f (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
& certutil.exe -backupkey -p labbackup $dir 2>&1 | Out-String | Write-Host
Write-Host "== backup files =="
Get-ChildItem $dir -ErrorAction SilentlyContinue | Select-Object Name, Length | Format-Table -AutoSize | Out-String | Write-Host
