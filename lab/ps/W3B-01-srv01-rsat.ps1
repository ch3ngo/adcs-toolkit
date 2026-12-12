<#
W3B-01-srv01-rsat.ps1
Wave 3 block 2: install the RSAT AD tooling on SRV01 so Locksmith and
PSPKIAudit can run there as a domain user (alice), not only on the CA.

Installs RSAT-AD-PowerShell and RSAT-ADCS-Mgmt, then proves the module loads
and that Get-ADObject can read the Configuration NC as LAB\alice.

Run on SRV01 as the local Administrator (guestcontrol).
#>

param(
    [string]$Mac,
    [string]$OutFile = 'C:\lab\export\windows-enum\rsat-install.txt'
)

$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path 'C:\lab\export\windows-enum' | Out-Null
$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s); Write-Host $s }

L "=== RSAT install on $env:COMPUTERNAME at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ==="
L "OS: $((Get-CimInstance Win32_OperatingSystem).Caption) build $([System.Environment]::OSVersion.Version)"

L ''
L '--- before ---'
foreach ($f in 'RSAT-AD-PowerShell','RSAT-ADCS-Mgmt') {
    $s = (Get-WindowsFeature -Name $f -ErrorAction SilentlyContinue)
    L ("{0}: installed={1}" -f $f, ($s.Installed))
}

L ''
L '--- Install-WindowsFeature ---'
foreach ($f in 'RSAT-AD-PowerShell','RSAT-ADCS-Mgmt') {
    try {
        $r = Install-WindowsFeature -Name $f -ErrorAction Stop
        L ("{0}: Success={1} RestartNeeded={2} ExitCode={3}" -f $f, $r.Success, $r.RestartNeeded, $r.ExitCode)
    } catch {
        L ("{0}: FAILED {1}" -f $f, $_.Exception.Message)
    }
}

L ''
L '--- after ---'
foreach ($f in 'RSAT-AD-PowerShell','RSAT-ADCS-Mgmt') {
    $s = (Get-WindowsFeature -Name $f -ErrorAction SilentlyContinue)
    L ("{0}: installed={1}" -f $f, ($s.Installed))
}

L ''
L '--- module import (local Administrator token, local only) ---'
try {
    Import-Module ActiveDirectory -ErrorAction Stop
    L "ActiveDirectory module: $((Get-Module ActiveDirectory).Version)"
    L "Get-ADObject: $((Get-Command Get-ADObject).Source)"
} catch {
    L "ActiveDirectory import FAILED: $($_.Exception.Message)"
}

L ''
L '--- LDAP read of the Configuration NC as LAB\alice ---'
$side = 'C:\lab\export\windows-enum\rsat-alice-check.txt'
Remove-Item $side -ErrorAction SilentlyContinue
$probe = @'
$ErrorActionPreference = 'Continue'
Import-Module ActiveDirectory
$cfg = (Get-ADRootDSE).configurationNamingContext
"config NC: $cfg"
$t = @(Get-ADObject -SearchBase "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg" -LDAPFilter '(objectClass=pKICertificateTemplate)')
"templates read as alice: $($t.Count)"
$a = Get-ADObject -Identity "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$cfg" -Properties cACertificate
"NTAuth cACertificate entries: $($a.cACertificate.Count)"
"whoami: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"
'@
Set-Content -Path 'C:\lab\w3b-rsat-alice.ps1' -Value $probe -Encoding ASCII
$cred = New-Object System.Management.Automation.PSCredential(
    'LAB\alice', (ConvertTo-SecureString 'P@ssw0rd-alice' -AsPlainText -Force))
$p = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
    -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru -Wait `
    -RedirectStandardOutput $side -RedirectStandardError "$side.err" `
    -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','C:\lab\w3b-rsat-alice.ps1')
L ("alice child exit={0}" -f $p.ExitCode)
if (Test-Path $side) { Get-Content $side | ForEach-Object { L "  $_" } }
if ((Test-Path "$side.err") -and (Get-Item "$side.err").Length -gt 0) {
    L '  --- stderr ---'
    Get-Content "$side.err" | ForEach-Object { L "  $_" }
}

$out | Set-Content -Path $OutFile -Encoding UTF8
Write-Host 'RESULT: RSAT_DONE'
