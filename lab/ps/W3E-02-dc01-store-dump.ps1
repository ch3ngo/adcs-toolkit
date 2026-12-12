<#
W3E-02-dc01-store-dump.ps1
Dumps the stores that decide PKINIT trust on DC01 for the H19 matrix.
The enterprise registry stores are keyed by certificate thumbprint, so the key
names are the thumbprints (no Blob decoding needed).
Prints one machine-parsable block.
#>
param(
    [string]$Label = 'cell',
    [string]$Thumb = '',
    [switch]$Events,
    [int]$EventsMinutes = 25
)

$ErrorActionPreference = 'Continue'

function RegThumbs($path) {
    if (-not (Test-Path $path)) { return @() }
    return @(Get-ChildItem $path -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
}

$rootLocal = @(Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue)
$rootLocalThumbs = @($rootLocal | ForEach-Object { $_.Thumbprint })
$regNt = @(RegThumbs 'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuth\Certificates')
$regRoot = @(RegThumbs 'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\Root\Certificates')
$regCA = @(RegThumbs 'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\CA\Certificates')

Write-Output "### DUMP label=$Label time=$((Get-Date).ToUniversalTime().ToString('s'))Z"
Write-Output ("KDC_STATE=" + (Get-Service kdc).Status)
Write-Output ("ROOT_LOCAL_COUNT=" + $rootLocal.Count)
foreach ($c in $rootLocal) { Write-Output ("ROOT_LOCAL_CERT thumb={0} subj={1}" -f $c.Thumbprint, $c.Subject) }
Write-Output ("ROOT_ENTERPRISE_REG_COUNT=" + $regRoot.Count)
foreach ($t in $regRoot) { Write-Output ("ROOT_ENTERPRISE_CERT thumb=" + $t) }
Write-Output ("NTAUTH_REG_COUNT=" + $regNt.Count)
foreach ($t in $regNt) { Write-Output ("NTAUTH_REG_CERT thumb=" + $t) }
Write-Output ("CA_REG_COUNT=" + $regCA.Count)
foreach ($t in $regCA) { Write-Output ("CA_REG_CERT thumb=" + $t) }

if ($Thumb -ne '') {
    $t = $Thumb.ToUpper() -replace '[^0-9A-F]', ''
    Write-Output ("CHECK thumb={0} in_local_root={1} in_enterprise_ntauth_reg={2} in_enterprise_root_reg={3} in_enterprise_ca_reg={4}" -f `
        $t, ($rootLocalThumbs -contains $t), ($regNt -contains $t), ($regRoot -contains $t), ($regCA -contains $t))
}
Write-Output '--- certutil -store -enterprise NTAuth (Subject/Thumbprint) ---'
(certutil -store -enterprise NTAuth 2>&1 | Select-String '^(Subject|Thumbprint):' | ForEach-Object { $_.Line })
Write-Output '--- certutil -store Root (Subject/Thumbprint) ---'
(certutil -store Root 2>&1 | Select-String '^(Subject|Thumbprint):' | ForEach-Object { $_.Line })

if ($Events) {
    $since = (Get-Date).AddMinutes(-$EventsMinutes)
    Write-Output "--- KDC / logon events since $($since.ToString('s')) ---"
    foreach ($log in @('Microsoft-Windows-Kerberos-Key-Distribution-Center/Operational','System')) {
        $found = $false
        try {
            Get-WinEvent -FilterHashtable @{ LogName = $log; StartTime = $since } -ErrorAction Stop |
              Where-Object { $_.Id -in 21,39,40,41,4,5 } |
              ForEach-Object {
                  $found = $true
                  Write-Output ("EVLOG={0} ID={1} Time={2} :: {3}" -f $log, $_.Id, $_.TimeCreated.ToUniversalTime().ToString('HH:mm:ss'), (($_.Message -split "`r?`n") -join ' | '))
              }
        } catch { Write-Output "EVLOG=$log : no events" }
        if (-not $found) { Write-Output "EVLOG=$log : none in window" }
    }
}
Write-Output 'RESULT: W3E02_OK'
