<#
2C-20-kdc-events.ps1
Wave 2C behaviour probe support: dump the current
StrongCertificateBindingEnforcement value and the KDC certificate-mapping
events 39, 40 and 41 in a time window.

Run on DC01. Read-only. Writes C:\lab\export\2C-kdc-<tag>.txt.
#>

param(
    [int]$WindowMinutes = 15,
    [string]$Tag = 'probe'
)

$ErrorActionPreference = 'Continue'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null

$start = (Get-Date).AddMinutes(-1 * $WindowMinutes)
$val = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc' -Name 'StrongCertificateBindingEnforcement' -ErrorAction SilentlyContinue).StrongCertificateBindingEnforcement
$cmm = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel' -Name 'CertificateMappingMethods' -ErrorAction SilentlyContinue).CertificateMappingMethods
Say ("host={0} tag={1} time={2}" -f $env:COMPUTERNAME, $Tag, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Say ("window_start={0}" -f $start.ToString('dd/MM/yyyy HH:mm:ss'))
if ($null -eq $val) { Say 'StrongCertificateBindingEnforcement=ABSENT' } else { Say ("StrongCertificateBindingEnforcement={0}" -f $val) }
if ($null -eq $cmm) { Say 'CertificateMappingMethods=ABSENT' } else { Say ("CertificateMappingMethods=0x{0:X}" -f [int]$cmm) }

Say ''
Say '== KDC events 39/40/41 =='
try {
    $ev = @(Get-WinEvent -FilterHashtable @{
        LogName      = 'System'
        ProviderName = 'Microsoft-Windows-Kerberos-Key-Distribution-Center'
        StartTime    = $start
        Id           = 39, 40, 41
    } -ErrorAction Stop)
} catch {
    $ev = @()
    Say ("event_query_note={0}" -f $_.Exception.Message)
}
Say ("event_count={0}" -f $ev.Count)
foreach ($e in ($ev | Sort-Object TimeCreated)) {
    Say ("--- id={0} time={1} ---" -f $e.Id, $e.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'))
    Say (($e.Message -replace "`r?`n", ' ').Trim())
}

$outFile = "C:\lab\export\2C-kdc-$Tag.txt"
$report | Set-Content -Path $outFile -Encoding UTF8
Say "WROTE $outFile"
