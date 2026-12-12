<#
W3F-00-ca01-baseline.ps1
Wave 3 block 6 pre-flight on CA01: build/flags baseline for ESC15, ESC17 and
Certighost, plus the chase-flag state. Read-only and defensive.
#>
$ErrorActionPreference = 'Continue'
Write-Host "=== CA01 baseline ==="
$cs = Get-Item C:\Windows\System32\certsrv.exe -ErrorAction SilentlyContinue
Write-Host ("certsrv.exe      : {0}" -f $(if ($cs) { $cs.VersionInfo.FileVersion } else { 'missing' }))
$pd = Get-Item C:\Windows\System32\certpdef.dll -ErrorAction SilentlyContinue
Write-Host ("certpdef.dll     : {0}" -f $(if ($pd) { $pd.VersionInfo.FileVersion } else { 'missing' }))
Write-Host ("os build         : {0}" -f (Get-CimInstance Win32_OperatingSystem).BuildNumber)
Write-Host ("capture time     : {0}" -f (Get-Date).ToString('s'))
certutil -getreg policy\EditFlags
certutil -getreg policy\DisableExtensionList
certutil -getreg CA\InterfaceFlags
certutil -getreg CA\CRLFlags
Write-Host "=== published templates ==="
certutil -CATemplates
Write-Host "=== CA certificates in LocalMachine\My ==="
Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue | ForEach-Object { Write-Host ("  {0} {1}" -f $_.Subject, $_.Thumbprint) }
$ca = Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like '*LAB-CA01-CA*' } | Select-Object -First 1
if ($ca) {
    Write-Host ("CA thumbprint: {0}" -f $ca.Thumbprint)
    Write-Host "CA extensions:"
    $ca.Extensions | ForEach-Object { Write-Host ("  {0}" -f $_.Oid.FriendlyName) }
} else {
    Write-Host "no LAB-CA01-CA certificate in LocalMachine\My"
}
Write-Host "=== CertSvc state ==="
Get-Service CertSvc | ForEach-Object { Write-Host ("  {0} {1}" -f $_.Name, $_.Status) }
Write-Host 'RESULT: W3F00_OK'
