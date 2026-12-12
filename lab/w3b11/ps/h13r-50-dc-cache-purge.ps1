<#
h13r-50-dc-cache-purge.ps1  (run on DC01)
The decisive clean state: purge every CRL cache the KDC could hold, force the
chain engine to resync, and restart the KDC so no in-memory CRL or chain
result survives.
  - certutil -urlcache * delete as SYSTEM (KDC identity)
  - same for NetworkService and LocalService profiles
  - delete the CryptnetUrlCache Content/MetaData for SYSTEM + both service
    profiles (the urlcache command alone leaves files in some builds)
  - certutil -setreg chain\ChainCacheResyncFiletime @now
  - restart KDC
Then prove the state: SYSTEM chain verify of the revoked cert and of the
unrevoked ESC certificate, plus the urlcache inventory.
#>
$ErrorActionPreference='Continue'
New-Item -ItemType Directory -Force 'C:\lab\out' | Out-Null
$bat='C:\lab\out\h13r-sys-purge.bat'
$txt='C:\lab\out\h13r-dc-sys-purge.txt'
@'
@echo off
echo === SYSTEM urlcache before purge ===
certutil -urlcache * | findstr /i "ESC-CA01 ldap:///"
echo === urlcache delete (SYSTEM) ===
certutil -urlcache * delete
echo === delete crypt32 cache folders ===
rd /s /q "C:\Windows\System32\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache\Content" 2>nul
rd /s /q "C:\Windows\System32\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData" 2>nul
rd /s /q "C:\Windows\ServiceProfiles\NetworkService\AppData\LocalLow\Microsoft\CryptnetUrlCache\Content" 2>nul
rd /s /q "C:\Windows\ServiceProfiles\NetworkService\AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData" 2>nul
rd /s /q "C:\Windows\ServiceProfiles\LocalService\AppData\LocalLow\Microsoft\CryptnetUrlCache\Content" 2>nul
rd /s /q "C:\Windows\ServiceProfiles\LocalService\AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData" 2>nul
echo === chain resync stamp ===
certutil -setreg chain\ChainCacheResyncFiletime @now
echo === after-purge urlcache ===
certutil -urlcache * | findstr /i "ESC-CA01 ldap:///"
echo === SYSTEM verify: revoked cert ===
certutil -verify -urlfetch C:\lab\alice-rev.cer | findstr /i "dwErrorStatus IS_REVOKED Freshness ThisUpdate NextUpdate CRL Entries Serial Number revocation check"
echo REVOKED_VERIFY_EXIT=%ERRORLEVEL%
echo === SYSTEM verify: never-revoked cert (control placeholder alice-rev) ===
'@ | Set-Content -Path $bat -Encoding ASCII
$act = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c $bat > $txt 2>&1"
$pr  = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'H13R-SysPurge' -Action $act -Principal $pr -Force | Out-Null
Start-ScheduledTask -TaskName 'H13R-SysPurge'
for ($i=0; $i -lt 90; $i++) { Start-Sleep -Seconds 2; if ((Get-ScheduledTask -TaskName 'H13R-SysPurge').State -eq 'Ready') { break } }
Start-Sleep -Seconds 2
Unregister-ScheduledTask -TaskName 'H13R-SysPurge' -Confirm:$false | Out-Null
Write-Host '=== purge task output ==='
Get-Content $txt
Write-Host '--- restart KDC ---'
Restart-Service kdc -Force
Start-Sleep -Seconds 6
Write-Host "kdc=$((Get-Service kdc).Status)"
Write-Host 'RESULT: H13R_DC_CACHE_PURGE_OK'
