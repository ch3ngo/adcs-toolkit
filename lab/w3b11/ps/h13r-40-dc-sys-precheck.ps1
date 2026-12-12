<#
h13r-40-dc-sys-precheck.ps1  (run on DC01)
After the revocation + CRL republish, BEFORE any cache purge: what does the
KDC's identity (SYSTEM) still believe about the revoked certificate? This is
the stale-cache reproduction, run in the same security context the KDC uses.
#>
$ErrorActionPreference='Continue'
New-Item -ItemType Directory -Force 'C:\lab\out' | Out-Null
$bat='C:\lab\out\h13r-sys-precheck.bat'
$txt='C:\lab\out\h13r-dc-sys-precheck.txt'
@'
@echo off
echo === SYSTEM chain verify of REVOKED alice-rev.cer, no cache purge ===
certutil -verify -urlfetch C:\lab\alice-rev.cer
echo VERIFY_EXIT=%ERRORLEVEL%
echo === CRL freshness / status lines ===
certutil -verify -urlfetch C:\lab\alice-rev.cer | findstr /i "dwErrorStatus IS_REVOKED Freshness ThisUpdate NextUpdate CRL Entries Serial Number revocation check"
echo === SYSTEM urlcache CRL rows ===
certutil -urlcache * | findstr /i "ESC-CA01 ldap:///"
'@ | Set-Content -Path $bat -Encoding ASCII
$act = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c $bat > $txt 2>&1"
$pr  = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'H13R-SysPrecheck' -Action $act -Principal $pr -Force | Out-Null
Start-ScheduledTask -TaskName 'H13R-SysPrecheck'
for ($i=0; $i -lt 90; $i++) { Start-Sleep -Seconds 2; if ((Get-ScheduledTask -TaskName 'H13R-SysPrecheck').State -eq 'Ready') { break } }
Start-Sleep -Seconds 2
Unregister-ScheduledTask -TaskName 'H13R-SysPrecheck' -Confirm:$false | Out-Null
Write-Host "=== task output ($(Get-Date -Format o)) ==="
Get-Content $txt
Write-Host 'RESULT: H13R_DC_SYS_PRECHECK_OK'
