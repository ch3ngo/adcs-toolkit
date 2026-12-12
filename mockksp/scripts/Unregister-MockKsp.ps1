# Unregister-MockKsp.ps1
#
# Removes the MockKSP provider registration and the broker service. Run as
# Administrator on CA01. If the CA is still configured to use MockKSP, run
# Move-CaKeyToMockKsp.ps1 -Rollback first (this script warns, it does not
# change the CA configuration).
#
# Lab only.

[CmdletBinding()]
param(
    [string]$Name = 'MockKSP',
    [string]$InstallDir = 'C:\ProgramData\MockKSP\bin',
    [switch]$RemoveFiles
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = [Security.Principal.WindowsPrincipal]::new($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'This script must run elevated (Administrator).'
    }
}

Assert-Admin

$mockKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Providers\$Name"
$caKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'

Write-Host "[1/4] Checking whether the CA is still using $Name"
$caUsingMock = @()
if (Test-Path -LiteralPath $caKey) {
    Get-ChildItem -LiteralPath $caKey | ForEach-Object {
        $csp = Join-Path $_.PSPath 'CSP'
        if (Test-Path -LiteralPath $csp) {
            $provider = (Get-ItemProperty -LiteralPath $csp -ErrorAction SilentlyContinue).Provider
            if ($provider -eq $Name) { $caUsingMock += $_.PSChildName }
        }
    }
}
if ($caUsingMock.Count -gt 0) {
    Write-Warning ("CA(s) still configured to use {0}: {1}. Run Move-CaKeyToMockKsp.ps1 -Rollback and restart CertSvc." -f $Name, ($caUsingMock -join ', '))
}

Write-Host "[2/4] Stopping and removing the broker service"
$exePath = Join-Path $InstallDir 'mockksp-broker.exe'
if (Test-Path -LiteralPath $exePath) {
    & $exePath uninstall
    if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) {
        Write-Warning "broker uninstall returned $LASTEXITCODE (continuing)"
    }
} else {
    & sc.exe stop MockKspBroker | Out-Null
    & sc.exe delete MockKspBroker | Out-Null
}

Write-Host "[3/4] Removing the provider registration"
if (Test-Path -LiteralPath $mockKey) {
    Remove-Item -LiteralPath $mockKey -Recurse -Force
    Write-Host "      removed $mockKey"
} else {
    Write-Host "      $mockKey was not present"
}

Write-Host "[4/4] Verifying"
# .NET Framework has no CngProvider enumeration; check the registry that CNG reads.
if (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Providers\$Name") {
    Write-Warning "$Name is still registered; reboot or restart the consuming service and re-check."
} else {
    Write-Host "      [OK] $Name is no longer registered with CNG"
}

if ($RemoveFiles) {
    if (Test-Path -LiteralPath $InstallDir) {
        $stateDir = Split-Path -Parent $InstallDir
        Remove-Item -LiteralPath $stateDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "      removed $stateDir (including logs and state, if present)"
    }
} else {
    Write-Host "      binaries left in $InstallDir (use -RemoveFiles to delete)"
}
