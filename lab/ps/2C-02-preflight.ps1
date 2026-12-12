<#
2C-02-preflight.ps1
Wave 2C pre-patch snapshot of one host: build, UBR, installed hotfixes, the
files the series cares about, service state and free space. Read-only.

Run on DC01 or CA01 before each CU install. Writes
C:\lab\export\2C-preflight-<host>-<tag>.txt.
#>

param(
    [string]$Tag = 'base'
)

$ErrorActionPreference = 'Continue'
$hostName = $env:COMPUTERNAME
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
function Section { param([string]$s) Say ''; Say "=== $s ===" }
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null

Section 'HOST'
Say "host=$hostName tag=$Tag time=$(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"

Section 'BUILD'
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Say ("ProductName={0}" -f $cv.ProductName)
Say ("CurrentBuild={0}.{1}" -f $cv.CurrentBuildNumber, $cv.UBR)
Say ("DisplayVersion={0}" -f $cv.DisplayVersion)
Say ("InstallTime={0}" -f $cv.InstallTime)

Section 'HOTFIX'
$hf = Get-HotFix | Sort-Object InstalledOn | Select-Object HotFixID, Description, InstalledOn
foreach ($h in $hf) { Say ("{0} {1} {2}" -f $h.HotFixID, $h.Description, $h.InstalledOn) }
Say ("hotfix_count={0}" -f @($hf).Count)

Section 'FILE VERSIONS'
foreach ($f in @(
    "$env:SystemRoot\System32\kdcsvc.dll",
    "$env:SystemRoot\System32\certsrv.exe",
    "$env:SystemRoot\System32\certpdef.dll",
    "$env:SystemRoot\System32\crypt32.dll",
    "$env:SystemRoot\System32\ntdsa.dll",
    "$env:SystemRoot\System32\ntdll.dll"
)) {
    if (Test-Path $f) {
        $v = (Get-Item $f).VersionInfo
        Say ("{0} FileVersion={1} ProductVersion={2}" -f (Split-Path $f -Leaf), $v.FileVersion, $v.ProductVersion)
    } else { Say ("{0} MISSING" -f (Split-Path $f -Leaf)) }
}

Section 'SERVICES'
foreach ($s in @('NTDS', 'DNS', 'CertSvc', 'W3SVC', 'Kdc', 'Netlogon')) {
    $svc = Get-Service $s -ErrorAction SilentlyContinue
    if ($svc) { Say ("{0}={1}/{2}" -f $s, $svc.Status, $svc.StartType) }
}

Section 'STRONG CERTIFICATE BINDING'
$scbeKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc'
$val = (Get-ItemProperty -Path $scbeKey -Name 'StrongCertificateBindingEnforcement' -ErrorAction SilentlyContinue).StrongCertificateBindingEnforcement
if ($null -eq $val) { Say 'StrongCertificateBindingEnforcement=ABSENT' }
else { Say ("StrongCertificateBindingEnforcement={0}" -f $val) }

Section 'DISK'
Get-PSDrive C | ForEach-Object { Say ("C_free_gb={0:N1} C_used_gb={1:N1}" -f ($_.Free/1GB), ($_.Used/1GB)) }

Section 'WINDOWS UPDATE POLICY'
$wu = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
Say ("NoAutoUpdate={0}" -f $wu.NoAutoUpdate)
$ausvc = Get-Service wuauserv -ErrorAction SilentlyContinue
Say ("wuauserv={0}/{1}" -f $ausvc.Status, $ausvc.StartType)

Section 'NAT CABLE'
try {
    Get-NetAdapter -ErrorAction Stop | ForEach-Object { Say ("adapter={0} status={1} ifindex={2}" -f $_.Name, $_.Status, $_.ifIndex) }
    Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        ForEach-Object { Say ("ip={0} if={1}" -f $_.IPAddress, $_.InterfaceAlias) }
} catch {}

$outFile = "C:\lab\export\2C-preflight-$hostName-$Tag.txt"
$report | Set-Content -Path $outFile -Encoding UTF8
Say "WROTE $outFile"
