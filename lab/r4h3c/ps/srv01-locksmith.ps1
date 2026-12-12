# r4h3c/ps/srv01-locksmith.ps1 - row 50: Locksmith audit (Mode 0, no prompts)
# as the domain admin on SRV01. 11/12/2026.
$ErrorActionPreference = 'Continue'
Import-Module 'C:\tools\Locksmith\Locksmith-main\Locksmith.psd1' -Force -ErrorAction Stop
Invoke-Locksmith -Mode 0 -Scans All 2>&1
Write-Host "LOCKSMIH_DONE"
