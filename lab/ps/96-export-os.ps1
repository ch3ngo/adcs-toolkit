<#
96-export-os.ps1
Records the exact OS build and patch level of a lab VM. The whole AD CS series
depends on having an unpatched baseline (Certifried, ESC6, ESC9/ESC10 legacy
behaviour were all changed by Windows security updates), so the build number,
UBR and the complete hotfix list have to be provable, not assumed.

Writes C:\lab\export\os-build.txt on the guest.
#>

$ErrorActionPreference = 'Stop'
$Out = 'C:\lab\export'
New-Item -ItemType Directory -Force -Path $Out | Out-Null

$key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$v   = Get-ItemProperty -Path $key

$lines = @()
$lines += "=== $env:COMPUTERNAME  $(Get-Date -Format 'dd/MM/yyyy HH:mm') ==="
$lines += "ProductName        : $($v.ProductName)"
$lines += "DisplayVersion     : $($v.DisplayVersion)"
$lines += "ReleaseId          : $($v.ReleaseId)"
$lines += "CurrentBuild       : $($v.CurrentBuild)"
$lines += "CurrentBuildNumber : $($v.CurrentBuildNumber)"
$lines += "UBR                : $($v.UBR)"
$lines += "FullBuild          : $($v.CurrentBuildNumber).$($v.UBR)"
$lines += "InstallationType   : $($v.InstallationType)"
$lines += "EditionID          : $($v.EditionID)"
$lines += "OSVersion (System.Environment) : $([System.Environment]::OSVersion.VersionString)"
$lines += "OSVersion (CIM)    : $((Get-CimInstance Win32_OperatingSystem).Version)"
$lines += "Caption            : $((Get-CimInstance Win32_OperatingSystem).Caption)"
$lines += "InstallDate        : $((Get-CimInstance Win32_OperatingSystem).InstallDate)"
$lines += ""
$lines += "=== Get-HotFix ==="
$lines += (Get-HotFix | Sort-Object InstalledOn |
           Select-Object HotFixID, Description, InstalledOn) | Format-Table -AutoSize | Out-String
$lines += "=== Get-WindowsUpdateLog proxy: installed packages matching KB (dism) ==="
$lines += (Get-WindowsPackage -Online -ErrorAction SilentlyContinue |
           Where-Object { $_.PackageName -match 'RollupFix|KB\d+' } |
           Select-Object PackageName, PackageState, ReleaseType) | Format-Table -AutoSize | Out-String
$lines += "=== Windows Update service state ==="
$lines += (Get-Service wuauserv, UsoSvc, WaaSMedicSvc -ErrorAction SilentlyContinue |
           Select-Object Name, Status, StartType) | Format-Table -AutoSize | Out-String
$lines += "=== Windows Update policy ==="
$wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
if (Test-Path $wu) {
    $lines += (Get-ItemProperty -Path $wu | Format-List | Out-String)
    if (Test-Path "$wu\AU") { $lines += (Get-ItemProperty -Path "$wu\AU" | Format-List | Out-String) }
} else {
    $lines += "no WindowsUpdate policy key"
}

($lines -join "`r`n") | Out-File -FilePath "$Out\os-build-$env:COMPUTERNAME.txt" -Encoding utf8
Write-Host ($lines -join "`n")
Write-Host "RESULT: EXPORT_OS_OK"
