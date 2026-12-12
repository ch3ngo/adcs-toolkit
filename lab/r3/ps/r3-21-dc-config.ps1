<#
r3-21-dc-config.ps1
R3 re-test helper (items 68-72). Set or delete, and read back from the export
file, the two KDC/Schannel mapping values:

  HKLM\SYSTEM\CurrentControlSet\Services\Kdc\StrongCertificateBindingEnforcement
  HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel\CertificateMappingMethods

Parameters:
  -Scbe '' | 'absent' | '0' | '1' | '2'
  -Cmm  '' | 'absent' | decimal or 0x-hex
  -Tag  evidence tag

Restarts the KDC only when a value changed. Run on DC01. Writes
C:\lab\export\r3-dc-<tag>.txt.
#>
param(
    [string]$Scbe = '',
    [string]$Cmm = '',
    [string]$Tag = 'r3'
)
$ErrorActionPreference = 'Continue'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
$kdcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc'
$schKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel'
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null
function GetVal { param($Path, [string]$Name) $v = (Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue).$Name; if ($null -eq $v) { 'ABSENT' } else { $v } }

Say ("host={0} tag={1} time={2}" -f $env:COMPUTERNAME, $Tag, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Say ("before_scbe={0}" -f (GetVal $kdcKey 'StrongCertificateBindingEnforcement'))
Say ("before_cmm_raw={0}" -f (GetVal $schKey 'CertificateMappingMethods'))
$bc = (Get-ItemProperty -Path $schKey -Name 'CertificateMappingMethods' -ErrorAction SilentlyContinue).CertificateMappingMethods
if ($null -ne $bc) { Say ("before_cmm_hex=0x{0:X}" -f [int]$bc) }

$changed = $false
if ($Scbe -ne '') {
    if ($Scbe -eq 'absent') { Remove-ItemProperty -Path $kdcKey -Name 'StrongCertificateBindingEnforcement' -ErrorAction SilentlyContinue; Say 'set_scbe=absent' }
    else { Set-ItemProperty -Path $kdcKey -Name 'StrongCertificateBindingEnforcement' -Value ([int]$Scbe) -Type DWord; Say ("set_scbe={0}" -f [int]$Scbe) }
    $changed = $true
}
if ($Cmm -ne '') {
    if ($Cmm -eq 'absent') { Remove-ItemProperty -Path $schKey -Name 'CertificateMappingMethods' -ErrorAction SilentlyContinue; Say 'set_cmm=absent' }
    else {
        $s = $Cmm.Trim()
        if ($s -match '^0[xX]') { $n = [Convert]::ToInt32($s.Substring(2), 16) } else { $n = [int]$s }
        Set-ItemProperty -Path $schKey -Name 'CertificateMappingMethods' -Value $n -Type DWord
        Say ("set_cmm=0x{0:X}" -f $n)
    }
    $changed = $true
}
if ($changed) {
    try { Restart-Service Kdc -Force -ErrorAction Stop; Say 'kdc_restarted=yes' }
    catch { Say ("kdc_restart_failed={0}" -f $_.Exception.Message) }
    Start-Sleep -Seconds 5
}
Say ("after_scbe={0}" -f (GetVal $kdcKey 'StrongCertificateBindingEnforcement'))
Say ("after_cmm_raw={0}" -f (GetVal $schKey 'CertificateMappingMethods'))
$ac = (Get-ItemProperty -Path $schKey -Name 'CertificateMappingMethods' -ErrorAction SilentlyContinue).CertificateMappingMethods
if ($null -ne $ac) { Say ("after_cmm_hex=0x{0:X}" -f [int]$ac) }
Say ("kdc_status={0}" -f (Get-Service Kdc).Status)
$report | Set-Content "C:\lab\export\r3-dc-$Tag.txt" -Encoding UTF8
Say "WROTE C:\lab\export\r3-dc-$Tag.txt"
