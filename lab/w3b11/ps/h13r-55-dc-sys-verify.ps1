<#
h13r-55-dc-sys-verify.ps1  (run on DC01)
SYSTEM-context chain verify of an arbitrary certificate file, with the CRL
block printed. Param: -Cer C:\lab\alice-2.cer -Tag alice2
#>
param([string]$Cer='C:\lab\alice-2.cer', [string]$Tag='x')
$ErrorActionPreference='Continue'
New-Item -ItemType Directory -Force 'C:\lab\out' | Out-Null
$bat='C:\lab\out\h13r-sys-verify.bat'
$txt="C:\lab\out\h13r-dc-sys-verify-$Tag.txt"
@"
@echo off
echo === SYSTEM verify $Cer ($Tag) ===
certutil -verify -urlfetch $Cer | findstr /i "dwErrorStatus IS_REVOKED Freshness ThisUpdate NextUpdate CRL Entries Serial Number revocation check"
echo VERIFY_EXIT=%ERRORLEVEL%
"@ | Set-Content -Path $bat -Encoding ASCII
$act = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c $bat > $txt 2>&1"
$pr  = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName "H13R-SysVerify-$Tag" -Action $act -Principal $pr -Force | Out-Null
Start-ScheduledTask -TaskName "H13R-SysVerify-$Tag"
for ($i=0; $i -lt 90; $i++) { Start-Sleep -Seconds 2; if ((Get-ScheduledTask -TaskName "H13R-SysVerify-$Tag").State -eq 'Ready') { break } }
Start-Sleep -Seconds 2
Unregister-ScheduledTask -TaskName "H13R-SysVerify-$Tag" -Confirm:$false | Out-Null
Get-Content $txt
Write-Host "RESULT: H13R_DC_SYS_VERIFY_$Tag`_OK"
