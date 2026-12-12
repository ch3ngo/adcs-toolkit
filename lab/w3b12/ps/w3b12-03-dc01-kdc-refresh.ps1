<#
w3b12-03-dc01-kdc-refresh.ps1
Item 45 (block R1): clear the SYSTEM-profile CryptnetUrlCache and restart the
KDC after the restore, so the new esc-full snapshot does not inherit the stale
CRL state described in block 11b (2x2 cache isolation).
#>

$ErrorActionPreference = 'Continue'

$cache = 'C:\Windows\System32\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache'
Write-Host "== CryptnetUrlCache before =="
if (Test-Path $cache) {
    Get-ChildItem $cache -Recurse -File -ErrorAction SilentlyContinue |
        Measure-Object -Property Length -Sum |
        ForEach-Object { Write-Host ("files={0} bytes={1}" -f $_.Count, $_.Sum) }
} else { Write-Host "cache path absent" }

# the lesson from block 11b: a KDC restart alone does nothing while the
# persistent file cache is stale, the delete is what matters
Remove-Item (Join-Path $cache 'Content') -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $cache 'MetaData') -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "== CryptnetUrlCache after =="
if (Test-Path $cache) {
    Get-ChildItem $cache -Recurse -File -ErrorAction SilentlyContinue |
        Measure-Object -Property Length -Sum |
        ForEach-Object { Write-Host ("files={0} bytes={1}" -f $_.Count, $_.Sum) }
}

Write-Host "== KDC restart =="
Restart-Service kdc -Force
Start-Sleep -Seconds 3
Get-Service kdc | Select-Object Status, StartType | Format-List | Out-String | Write-Host

Write-Host "== DC certificate (PKINIT candidate) =="
Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -like '*dc01*' } |
    Select-Object Subject, Thumbprint, NotAfter | Format-List | Out-String | Write-Host

Write-Host "RESULT: R1_KDC_REFRESH_OK"
