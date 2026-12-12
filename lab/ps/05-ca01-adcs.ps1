<#
05-ca01-adcs.ps1
Installs an Enterprise Root CA on CA01 and the Certification Authority Web
Enrollment role (certsrv over HTTP), then exports the CA configuration.

Design notes:
 - One Enterprise Root CA named LAB-CA01-CA, RSA 2048 / SHA256, 10 year validity:
   the smallest realistic setup that still supports every ESC scenario.
 - Roles installed: Certification Authority + Certification Authority Web
   Enrollment (needed for ESC8 / ESC11 relay testing).
   Certificate Enrollment Web Service (CES) and Certificate Enrollment Policy
   Web Service (CEP) are NOT installed on purpose: the base lab keeps the
   surface minimal, later waves can add them if a scenario needs them.
 - certsrv is left on HTTP only (no HTTPS binding), which is the default and
   the condition ESC8 requires.
#>

$ErrorActionPreference = 'Stop'
$LogDir = 'C:\lab\logs'
New-Item -ItemType Directory -Force -Path $LogDir, 'C:\lab\export' | Out-Null
Start-Transcript -Path "$LogDir\05-ca01-adcs.log" -Append | Out-Null

$CACommonName = 'LAB-CA01-CA'
Write-Host "=== 05-ca01-adcs start: $env:COMPUTERNAME domain=$((Get-CimInstance Win32_ComputerSystem).Domain) ==="

Write-Host "--- installing ADCS features ---"
$r = Install-WindowsFeature -Name ADCS-Cert-Authority, ADCS-Web-Enrollment -IncludeManagementTools
Write-Host "Install-WindowsFeature Success=$($r.Success) RestartNeeded=$($r.RestartNeeded)"

Import-Module ADCSDeployment -ErrorAction Stop

# The CertSvc service stub exists as soon as the feature is installed, so the
# test has to look for the CA configuration key instead. Using Get-Service here
# skipped the actual CA install on the first pass and left a stopped, disabled
# CertSvc with no registry configuration.
$caCfg = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$CACommonName"
if (-not (Test-Path $caCfg)) {
    Write-Host "--- installing Enterprise Root CA $CACommonName ---"
    Install-AdcsCertificationAuthority `
        -CAType EnterpriseRootCA `
        -CACommonName $CACommonName `
        -CryptoProviderName 'RSA#Microsoft Software Key Storage Provider' `
        -KeyLength 2048 `
        -HashAlgorithmName SHA256 `
        -ValidityPeriod Years `
        -ValidityPeriodUnits 10 `
        -Force
} else {
    Write-Host "CA service already present, skipping Install-AdcsCertificationAuthority"
}

$we = Get-WindowsFeature -Name ADCS-Web-Enrollment
if ($we.Installed) {
    $site = Get-WebSite -Name 'Default Web Site' -ErrorAction SilentlyContinue
    if (-not (Test-Path 'C:\Windows\System32\CertSrv\en-US')) {
        Write-Host "--- installing CA Web Enrollment ---"
        Install-AdcsWebEnrollment -Force
    } else {
        Write-Host "Web Enrollment already configured"
    }
}

Write-Host "--- services ---"
Get-Service CertSvc, W3SVC | Select-Object Name, Status, StartType | Format-Table -AutoSize | Out-String | Write-Host

Write-Host "--- CA registry ---"
$out = & certutil -getreg CA 2>&1
$out | Out-String | Write-Host
$out | Out-File -FilePath 'C:\lab\export\certutil-getreg-CA.txt' -Encoding utf8

Write-Host "--- CA templates ---"
$tpl = & certutil -CATemplates 2>&1
$tpl | Out-String | Write-Host
$tpl | Out-File -FilePath 'C:\lab\export\certutil-CATemplates.txt' -Encoding utf8

Write-Host "--- certsrv http check ---"
try {
    $resp = Invoke-WebRequest -Uri 'http://localhost/certsrv/' -UseBasicParsing -TimeoutSec 20
    Write-Host "certsrv HTTP status: $($resp.StatusCode)"
    $resp.StatusCode | Out-File -FilePath 'C:\lab\export\certsrv-http-status.txt' -Encoding utf8
} catch {
    Write-Host "certsrv HTTP check failed: $($_.Exception.Message)"
}

# Fail loudly: an AD CS install that does not leave a running CertSvc must not
# be reported as success.
$svc = Get-Service CertSvc -ErrorAction SilentlyContinue
if (-not $svc -or $svc.Status -ne 'Running') {
    Write-Host "RESULT: ADCS_FAILED CertSvc not running"
    Stop-Transcript | Out-Null
    exit 1
}
Write-Host "RESULT: ADCS_OK CA=LAB-CA01-CA"
Stop-Transcript | Out-Null
