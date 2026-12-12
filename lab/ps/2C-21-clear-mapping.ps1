<#
2C-21-clear-mapping.ps1
Wave 2C probe: delete the two mapping overrides so the branch's TRUE DEFAULT
is measured, not the lab toggle's explicit SCBE=2.

  HKLM\SYSTEM\CurrentControlSet\Services\Kdc\StrongCertificateBindingEnforcement
  HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel\CertificateMappingMethods

The lab toggle wrote SCBE=2 on every esc-full branch, which hides the real
default on patch levels where SCBE is honoured. This script removes both values,
restarts the KDC and reports the state before and after.

Run on DC01. Writes C:\lab\export\2C-clear-mapping-<tag>.txt.
#>

param(
    [string]$Tag = 'probe'
)

$ErrorActionPreference = 'Continue'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
$kdcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc'
$schKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel'
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null

function Get-Val {
    param([string]$Path, [string]$Name)
    $v = (Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue).$Name
    if ($null -eq $v) { return 'ABSENT' } else { return $v }
}

Say ("host={0} tag={1} time={2}" -f $env:COMPUTERNAME, $Tag, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Say ("before_scbe={0}" -f (Get-Val $kdcKey 'StrongCertificateBindingEnforcement'))
Say ("before_cmm={0}" -f (Get-Val $schKey 'CertificateMappingMethods'))

Remove-ItemProperty -Path $kdcKey -Name 'StrongCertificateBindingEnforcement' -ErrorAction SilentlyContinue
Remove-ItemProperty -Path $schKey -Name 'CertificateMappingMethods' -ErrorAction SilentlyContinue
Say 'deleted both values'

try {
    Restart-Service Kdc -Force -ErrorAction Stop
    Say 'kdc_restarted=yes'
} catch {
    Say ("kdc_restart_failed={0}" -f $_.Exception.Message)
}
Start-Sleep -Seconds 4

Say ("after_scbe={0}" -f (Get-Val $kdcKey 'StrongCertificateBindingEnforcement'))
Say ("after_cmm={0}" -f (Get-Val $schKey 'CertificateMappingMethods'))
Say ("kdc_status={0}" -f (Get-Service Kdc).Status)

$outFile = "C:\lab\export\2C-clear-mapping-$Tag.txt"
$report | Set-Content -Path $outFile -Encoding UTF8
Say "WROTE $outFile"
