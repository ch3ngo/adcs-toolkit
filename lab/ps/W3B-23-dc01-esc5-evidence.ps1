<#
W3B-23-dc01-esc5-evidence.ps1
Wave 3 block 2b: capture the DC-side state and events the ESC5a/Q3/Q9 tests need
in the record, after the tests (not a baseline dump).

Sections: NTAuth contents, the local / enterprise / Root / CA store entries for
the test CAs, the KDC smart card logon failures (event 21) with their exact
chain status, and the 5136s for the NTAuth writes.
#>
param([string]$Mac, [string]$OutDir = 'C:\lab\export\esc5')
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s); Write-Host $s }
Import-Module ActiveDirectory
$cfg = (Get-ADRootDSE).configurationNamingContext

L "=== ESC5 evidence dump on $env:COMPUTERNAME at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ==="
L ''
L '--- NTAuthCertificates (AD) ---'
$na = Get-ADObject -Identity "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$cfg" -Properties cACertificate
L ("count: {0}" -f @($na.cACertificate).Count)
foreach ($c in @($na.cACertificate)) {
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(,$c)
    L ("  {0} (notAfter {1})" -f $cert.Subject, $cert.NotAfter.ToString('dd/MM/yyyy'))
}

L ''
L '--- stores containing the test CAs ---'
foreach ($store in @('Root', 'CA', 'NTAuth')) {
    L ("store {0}:" -f $store)
    (& certutil -store $store 2>&1) | Select-String -Pattern 'Subject:' | ForEach-Object {
        if ($_.Line -match 'Rogue|SubCA|LAB-CA01-CA') { L ("  " + $_.Line.Trim()) }
    }
}
L 'store -enterprise NTAuth:'
(& certutil -store -enterprise NTAuth 2>&1) | Select-String -Pattern 'Subject:' | ForEach-Object { L ("  " + $_.Line.Trim()) }
L ("EnterpriseCertificates registry key present: {0}" -f (Test-Path 'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuthCertificates'))

L ''
L '--- KDC smart card logon failures (event 21) ---'
Get-WinEvent -FilterHashtable @{LogName='System'; Id=21} -MaxEvents 12 -ErrorAction SilentlyContinue |
    Sort-Object TimeCreated | ForEach-Object {
        $msg = ($_.Message -replace '\s+', ' ')
        L ("{0}  {1}" -f $_.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'), $msg)
    }

L ''
L '--- 5136 for NTAuthCertificates writes ---'
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5136; StartTime=(Get-Date).AddHours(-2)} -ErrorAction SilentlyContinue |
    ForEach-Object {
        $x = [xml]$_.ToXml(); $d = @{}
        foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        if ($d['ObjectDN'] -match 'NTAuthCertificates' -and $d['AttributeLDAPDisplayName'] -eq 'cACertificate') {
            L ("record {0} {1} op={2} subject={3}" -f $_.RecordId, $_.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'), $d['OperationType'], $d['SubjectUserName'])
        }
    }

L ''
L 'RESULT: ESC5_EVIDENCE_DONE'
$out | Set-Content -Path "$OutDir\esc5-dc-evidence.txt" -Encoding UTF8
