<#
W3G-40-dc01-q38-disable-kdc.ps1
Q38 phase 1: make the KDC's only PKINIT certificate unusable by denying SYSTEM
read on its private key file, restart the KDC, and show the state. The key file
is the CAPI container name reported by certutil -store My.
#>
param([ValidateSet('disable','restore')][string]$Action = 'disable')
$ErrorActionPreference = 'Stop'
$container = 'a4816ade627210526fceb120aa721c20_1ce7e1fa-5e98-462a-b897-303ccefbe743'
$keyFile = Join-Path 'C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys' $container
Write-Host "key file: $keyFile"
if (-not (Test-Path -LiteralPath $keyFile)) { throw 'key file not found; certutil -store My reports a different container now' }
if ($Action -eq 'disable') {
    & icacls.exe $keyFile /deny 'NT AUTHORITY\SYSTEM:(R)' | ForEach-Object { "  $_" }
} else {
    & icacls.exe $keyFile /remove:d 'NT AUTHORITY\SYSTEM' | ForEach-Object { "  $_" }
}
& icacls.exe $keyFile | Select-Object -First 4 | ForEach-Object { "  $($_.Trim())" }
Restart-Service kdc -Force
Start-Sleep -Seconds 6
Write-Host ("kdc={0}" -f (Get-Service kdc).Status)
Write-Host '--- cert store still lists the certificate ---'
Get-ChildItem Cert:\LocalMachine\My | ForEach-Object { "  $($_.Thumbprint) $($_.Subject) eku=$(($_.EnhancedKeyUsageList | ForEach-Object { $_.ObjectId }) -join ',')" }
Write-Host '--- LDAPS listener probe ---'
$tcp = New-Object Net.Sockets.TcpClient
try { $tcp.Connect('dc01.lab.local',636); Write-Host '  tcp636 open' } catch { Write-Host "  tcp636 closed: $($_.Exception.Message)" } finally { $tcp.Dispose() }
Write-Host "RESULT: Q38_$($Action.ToUpper())_DONE"
