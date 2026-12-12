param(
    [ValidateSet('On','Off','Keep')][string]$Http = 'Keep',
    [ValidateSet('None','Allow','Require','Keep')][string]$Epa = 'Keep'
)
# Wave 3 block 4: put the certsrv site into one exact ESC8 variant state.
# The lab toggle (esc8-epa.ps1) only manages the 443 binding and EPA; the HTTP
# binding has to be removable to test "HTTPS only", so this script owns both.
$ErrorActionPreference = 'Stop'
Import-Module WebAdministration -ErrorAction Stop
$site = 'Default Web Site'

if ($Epa -ne 'Keep') {
    Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $site `
        -Filter 'system.webServer/security/authentication/windowsAuthentication/extendedProtection' `
        -Name tokenChecking -Value $Epa
}

if ($Http -eq 'Off') {
    Get-WebBinding -Name $site -Protocol http -Port 80 -ErrorAction SilentlyContinue |
        ForEach-Object { Remove-WebBinding -Name $site -Protocol http -Port 80 -ErrorAction SilentlyContinue }
}
if ($Http -eq 'On') {
    if (-not (Get-WebBinding -Name $site -Protocol http -Port 80 -ErrorAction SilentlyContinue)) {
        New-WebBinding -Name $site -Protocol http -Port 80 -IPAddress '*' | Out-Null
    }
}

$epa = (Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $site `
        -Filter 'system.webServer/security/authentication/windowsAuthentication/extendedProtection').tokenChecking
$bindings = (Get-WebBinding -Name $site | Select-Object -ExpandProperty bindingInformation) -join ','
$nHttp = @(Get-WebBinding -Name $site -Protocol http -ErrorAction SilentlyContinue).Count
$nHttps = @(Get-WebBinding -Name $site -Protocol https -ErrorAction SilentlyContinue).Count
Write-Host "EPA=$epa HTTP=$nHttp HTTPS=$nHttps bindings=$bindings"
# Direct probe of both channels, so the state is measured from the wire and not
# only from the IIS configuration.
foreach ($u in 'http://ca01.lab.local/certsrv/','https://ca01.lab.local/certsrv/') {
    try {
        $r = Invoke-WebRequest -Uri $u -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 10 -ErrorAction Stop
        Write-Host "PROBE $u -> $($r.StatusCode) auth=$($r.Headers['WWW-Authenticate'])"
    } catch {
        $resp = $_.Exception.Response
        if ($resp) { Write-Host "PROBE $u -> $([int]$resp.StatusCode) auth=$($resp.Headers['WWW-Authenticate'])" }
        else { Write-Host "PROBE $u -> ERROR $($_.Exception.Message)" }
    }
}
'RESULT: ESC8_VARIANT_SET'
