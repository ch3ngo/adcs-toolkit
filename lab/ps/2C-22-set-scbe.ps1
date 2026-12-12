<#
2C-22-set-scbe.ps1
Wave 2C behaviour probe support: set or clear
HKLM\SYSTEM\CurrentControlSet\Services\Kdc\StrongCertificateBindingEnforcement
and restart the KDC so the value is read again.

Values: absent | 0 | 1 | 2.

Run on DC01. Writes C:\lab\export\2C-scbe-<tag>.txt.
#>

param(
    [string]$Value = 'absent',
    [string]$Tag = 'probe'
)

$ErrorActionPreference = 'Continue'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
$key = 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc'
$name = 'StrongCertificateBindingEnforcement'

$before = (Get-ItemProperty -Path $key -Name $name -ErrorAction SilentlyContinue).$name
Say ("host={0} tag={1} time={2}" -f $env:COMPUTERNAME, $Tag, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Say ("before={0}" -f $(if ($null -eq $before) { 'ABSENT' } else { $before }))

if ($Value -eq 'absent') {
    Remove-ItemProperty -Path $key -Name $name -ErrorAction SilentlyContinue
    Say 'action=removed'
} else {
    $n = [int]$Value
    if ($n -lt 0 -or $n -gt 2) { Say "invalid value $Value"; exit 2 }
    Set-ItemProperty -Path $key -Name $name -Value $n -Type DWord
    Say ("action=set value={0}" -f $n)
}

try {
    Restart-Service Kdc -Force -ErrorAction Stop
    Say 'kdc_restarted=yes'
} catch {
    Say ("kdc_restart_failed={0}" -f $_.Exception.Message)
}
Start-Sleep -Seconds 4

$after = (Get-ItemProperty -Path $key -Name $name -ErrorAction SilentlyContinue).$name
Say ("after={0}" -f $(if ($null -eq $after) { 'ABSENT' } else { $after }))
$cmm = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel' -Name 'CertificateMappingMethods' -ErrorAction SilentlyContinue).CertificateMappingMethods
Say ("cmm={0}" -f $(if ($null -eq $cmm) { 'ABSENT' } else { ('0x{0:X}' -f [int]$cmm) }))
$svc = Get-Service Kdc -ErrorAction SilentlyContinue
Say ("kdc_status={0}" -f $svc.Status)

$outFile = "C:\lab\export\2C-scbe-$Tag.txt"
$report | Set-Content -Path $outFile -Encoding UTF8
Say "WROTE $outFile"
