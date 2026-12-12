<#
h13r-51-dc-cache-purge-norestart.ps1  (run on DC01)
Same cache purge as h13r-50 but WITHOUT restarting the KDC, to separate the
persistent crypt32 cache from the KDC's in-memory state.
#>
$ErrorActionPreference='Continue'
New-Item -ItemType Directory -Force 'C:\lab\out' | Out-Null
$bat='C:\lab\out\h13r-sys-purge-nr.bat'
$txt='C:\lab\out\h13r-dc-sys-purge-nr.txt'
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
'@ | Set-Content -Path $bat -Encoding ASCII
$act = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c $bat > $txt 2>&1"
$pr  = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'H13R-SysPurgeNR' -Action $act -Principal $pr -Force | Out-Null
Start-ScheduledTask -TaskName 'H13R-SysPurgeNR'
for ($i=0; $i -lt 90; $i++) { Start-Sleep -Seconds 2; if ((Get-ScheduledTask -TaskName 'H13R-SysPurgeNR').State -eq 'Ready') { break } }
Start-Sleep -Seconds 2
Unregister-ScheduledTask -TaskName 'H13R-SysPurgeNR' -Confirm:$false | Out-Null
Get-Content $txt
Write-Host "kdc=$((Get-Service kdc).Status)"
Write-Host 'RESULT: H13R_DC_CACHE_PURGE_NORESTART_OK'
