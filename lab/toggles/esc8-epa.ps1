<#
esc8-epa.ps1
Toggles the ESC8 conditions on the certsrv site: IIS Extended Protection for
Windows Authentication, and whether an HTTPS binding exists.

  -Epa None|Allow|Require   tokenChecking value (None is the vulnerable default)
  -Https On|Off             create/remove the 443 binding (with a self-signed
                            cert for ca01.lab.local when creating)
  -On                       shorthand: -Epa None -Https Off  (ESC8 exploitable over HTTP)
  -Off                      shorthand: -Epa Require -Https On (hardened)
  -Status                   print EPA, the bindings, and the cert thumbprint

The value is read straight from the IIS configuration, so the report cannot
disagree with what the site is actually doing.

Previous state is recorded in C:\lab\state\esc8-epa.json.

Run on CA01 as local Administrator.
#>

param(
    [ValidateSet('None','Allow','Require')][string]$Epa,
    [ValidateSet('On','Off')][string]$Https,
    [switch]$On,
    [switch]$Off,
    [switch]$Status
)

$ErrorActionPreference = 'Stop'
Import-Module WebAdministration -ErrorAction Stop
$stateDir = 'C:\lab\state'
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
$statePath = Join-Path $stateDir 'esc8-epa.json'
$site = 'Default Web Site'
$dnsName = 'ca01.lab.local'

if ($On)  { $Epa = 'None';    $Https = 'Off' }
if ($Off) { $Epa = 'Require'; $Https = 'On'  }

function Get-Epa {
    try {
        # Get-WebConfigurationProperty returns an empty string for this nested
        # attribute; reading the element and its tokenChecking property works.
        (Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $site `
            -Filter 'system.webServer/security/authentication/windowsAuthentication/extendedProtection').tokenChecking
    } catch { "READ_FAILED: $_" }
}

function Get-HttpsBinding {
    Get-WebBinding -Name $site -Protocol https -ErrorAction SilentlyContinue
}

function Show-State {
    $epa = Get-Epa
    $http = @(Get-WebBinding -Name $site -Protocol http -ErrorAction SilentlyContinue)
    $https = @(Get-HttpsBinding)
    Write-Host "site            = $site"
    Write-Host "EPA tokenChecking = $epa"
    Write-Host "http bindings   = $($http.Count)"
    Write-Host "https bindings  = $($https.Count)"
    foreach ($b in $https) {
        Write-Host ("  {0}" -f $b.bindingInformation)
        try {
            $thumb = (Get-WebConfigurationProperty -PSPath "IIS:\Sites\$site" -Filter 'system.webServer/security/access' -Name sslFlags -ErrorAction SilentlyContinue)
        } catch { }
    }
    if ($https.Count -gt 0) {
        $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -like "*$dnsName*" } | Select-Object -First 1
        if ($cert) { Write-Host "https cert thumbprint = $($cert.Thumbprint)" }
    }
    $vuln = ($epa -ne 'Require' -and $http.Count -gt 0)
    Write-Host "STATUS: esc8=$(if ($vuln) { 'ON' } else { 'OFF' }) epa=$epa http=$($http.Count) https=$($https.Count)"
}

if (-not $Epa -and -not $Https -and -not $Status) { $Status = $true }
if ($Status -and -not $Epa -and -not $Https) { Show-State; return }

$beforeEpa = Get-Epa
$beforeHttps = [bool](Get-HttpsBinding)

@{
    Toggle       = 'esc8-epa'
    BeforeEpa    = $beforeEpa
    AfterEpa     = $(if ($Epa) { $Epa } else { $beforeEpa })
    BeforeHttps  = $beforeHttps
    AfterHttps   = $(if ($Https) { $Https -eq 'On' } else { $beforeHttps })
    At           = (Get-Date).ToString('s')
} | ConvertTo-Json | Set-Content -Path $statePath -Encoding UTF8

if ($Epa) {
    # The extendedProtection element is locked at site scope by default
    # (overrideModeDefault="Deny"), so the write goes to a <location> tag in
    # applicationHost.config instead of to web.config.
    Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $site `
        -Filter 'system.webServer/security/authentication/windowsAuthentication/extendedProtection' `
        -Name tokenChecking -Value $Epa
    Write-Host "EPA tokenChecking $beforeEpa -> $Epa"
}

if ($Https -eq 'On' -and -not (Get-HttpsBinding)) {
    $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -like "*$dnsName*" } | Select-Object -First 1
    if (-not $cert) {
        $cert = New-SelfSignedCertificate -DnsName $dnsName, $env:COMPUTERNAME `
            -CertStoreLocation Cert:\LocalMachine\My `
            -Subject "CN=$dnsName" -NotAfter (Get-Date).AddYears(3)
        Write-Host "created self-signed certificate $($cert.Thumbprint) for $dnsName"
    }
    New-WebBinding -Name $site -Protocol https -Port 443 -IPAddress '*' | Out-Null
    $appid = '{4dc3e181-e14b-4a21-b022-59fc669b0914}'
    & netsh http delete sslcert ipport=0.0.0.0:443 2>&1 | Out-Null
    & netsh http add sslcert ipport=0.0.0.0:443 certhash=$($cert.Thumbprint) appid=$appid 2>&1 | ForEach-Object { "  $_" }
    Write-Host 'HTTPS binding added on 443'
}

if ($Https -eq 'Off' -and (Get-HttpsBinding)) {
    Remove-WebBinding -Name $site -Protocol https -Port 443 -ErrorAction SilentlyContinue
    & netsh http delete sslcert ipport=0.0.0.0:443 2>&1 | Out-Null
    Write-Host 'HTTPS binding removed'
}

Show-State
Write-Host 'RESULT: ESC8_TOGGLE_OK'
