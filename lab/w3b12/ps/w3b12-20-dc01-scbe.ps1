<#
w3b12-20-dc01-scbe.ps1
Item 16 (block R1): set/read the strong-mapping registry state on the 707 DC and
dump the certificate-mapping events (KDC 39/40/41 in the System log) plus the
4768 outcome, with every field the KDC records.

  -Scbe absent|1|2   write or remove StrongCertificateBindingEnforcement, then
                     restart the KDC (the value is read at KDC start)
  -Tag name          label for the output
  -Dump               dump the most recent mapping events and 4768s
#>

param(
    [string]$Scbe = 'keep',
    [string]$Tag  = 'probe',
    [switch]$Dump
)

$ErrorActionPreference = 'Continue'
$kdcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc'
$cmmKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel'

Write-Host ("== {0} : {1} ==" -f $Tag, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Write-Host ("host={0}" -f $env:COMPUTERNAME)
Write-Host ("build={0}" -f (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)

if ($Scbe -ne 'keep') {
    if ($Scbe -eq 'absent') {
        Remove-ItemProperty -Path $kdcKey -Name StrongCertificateBindingEnforcement -ErrorAction SilentlyContinue
        Write-Host 'SCBE: removed (key absent)'
    } else {
        New-ItemProperty -Path $kdcKey -Name StrongCertificateBindingEnforcement -PropertyType DWord `
            -Value ([int]$Scbe) -Force | Out-Null
        Write-Host ("SCBE: set to {0}" -f $Scbe)
    }
    Restart-Service kdc -Force
    Start-Sleep -Seconds 4
    Write-Host ("kdc service: {0}" -f (Get-Service kdc).Status)
}

$scbe = (Get-ItemProperty -Path $kdcKey -Name StrongCertificateBindingEnforcement -ErrorAction SilentlyContinue).StrongCertificateBindingEnforcement
$cmm  = (Get-ItemProperty -Path $cmmKey -Name CertificateMappingMethods -ErrorAction SilentlyContinue).CertificateMappingMethods
if ($null -eq $scbe) { Write-Host 'StrongCertificateBindingEnforcement=ABSENT' } else { Write-Host ("StrongCertificateBindingEnforcement={0}" -f $scbe) }
if ($null -eq $cmm)  { Write-Host 'CertificateMappingMethods=ABSENT' } else { Write-Host ("CertificateMappingMethods=0x{0:x}" -f $cmm) }

if ($Dump) {
    Write-Host ''
    Write-Host '== KDC certificate-mapping events (System, last 8) =='
    $ev = Get-WinEvent -FilterHashtable @{ LogName='System'; Id=@(39,40,41) } -MaxEvents 8 -ErrorAction SilentlyContinue
    if (-not $ev) { Write-Host 'none' }
    foreach ($e in ($ev | Sort-Object TimeCreated)) {
        Write-Host ("--- id={0} level={1} time={2}" -f $e.Id, $e.LevelDisplayName, $e.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'))
        $x = [xml]$e.ToXml()
        $x.Event.EventData.Data | ForEach-Object { Write-Host ("    {0} = {1}" -f $_.Name, ($_.'#text' -replace "`r?`n", ' ')) }
        Write-Host ("    message: " + (($e.Message -replace "`r?`n", ' ').Substring(0, [Math]::Min(240, ($e.Message -replace "`r?`n", ' ').Length))))
    }

    Write-Host ''
    Write-Host '== 4768 (Security, last 5) =='
    $t = Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4768 } -MaxEvents 5 -ErrorAction SilentlyContinue
    if (-not $t) { Write-Host 'none' }
    foreach ($e in ($t | Sort-Object TimeCreated)) {
        $x = [xml]$e.ToXml()
        $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        Write-Host ("--- {0} target={1} status={2} preauth={3} serial={4} thumb={5}" -f `
            $e.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'), $d['TargetUserName'], $d['Status'], $d['PreAuthType'], $d['CertSerialNumber'], $d['CertThumbprint'])
        Write-Host ("    certSubject={0} certIssuer={1}" -f $d['CertSubject'], $d['CertIssuer'])
    }
}

Write-Host ("RESULT: R1_SCBE_{0}_DONE" -f $Tag)
