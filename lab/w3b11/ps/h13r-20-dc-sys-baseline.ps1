<#
h13r-20-dc-sys-baseline.ps1  (run on DC01)
Phase A: what the KDC's own identity (SYSTEM) sees before revocation.
Runs certutil as SYSTEM through a one-shot scheduled task: urlcache inventory
and a -urlfetch chain verify of the fresh alice certificate. Also snapshots
the SYSTEM CryptnetUrlCache file list for later parsing.
#>
$ErrorActionPreference='Continue'
New-Item -ItemType Directory -Force 'C:\lab\out' | Out-Null
$bat='C:\lab\out\h13r-sys-baseline.bat'
$txt='C:\lab\out\h13r-dc-sys-baseline.txt'
@'
@echo off
echo === SYSTEM urlcache (CRL rows) ===
certutil -urlcache *
echo === SYSTEM chain verify of fresh alice-rev.cer ===
certutil -verify -urlfetch C:\lab\alice-rev.cer
echo VERIFY_EXIT=%ERRORLEVEL%
echo === SYSTEM cache file list ===
dir /s /b C:\Windows\System32\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache
'@ | Set-Content -Path $bat -Encoding ASCII

$act = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c $bat > $txt 2>&1"
$pr  = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'H13R-SysBaseline' -Action $act -Principal $pr -Force | Out-Null
Start-ScheduledTask -TaskName 'H13R-SysBaseline'
for ($i=0; $i -lt 90; $i++) { Start-Sleep -Seconds 2; if ((Get-ScheduledTask -TaskName 'H13R-SysBaseline').State -eq 'Ready') { break } }
Start-Sleep -Seconds 2
Unregister-ScheduledTask -TaskName 'H13R-SysBaseline' -Confirm:$false | Out-Null
Write-Host "=== task output ($(Get-Date -Format o)) ==="
Get-Content $txt
Write-Host 'RESULT: H13R_DC_SYS_BASELINE_OK'
