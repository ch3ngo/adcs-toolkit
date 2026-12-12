<#
2B-93-dc01-kra-publish.ps1
Wave 2B: make the KRA certificate visible to clients and confirm it.

Clients build the CMC archival request from the KRA certificate that AD holds
under CN=KRA,CN=Public Key Services,CN=Services,<config>. The attribute is
userCertificate on the KRA object (that is what certutil -dspublish writes),
while cACertificate stays empty. This script reads both attributes, publishes
C:\lab\kra\kra-ad.cer if the object carries no certificate yet, then re-reads
and reports the thumbprint so the CA-side KRACertHash can be compared with it.

Also clears the DNS client cache so the stale 10.0.0.15 answer disappears from
the resolver cache after 2B-92 removed the records.

Run on DC01.
#>

param(
    [string]$Mac,
    [string]$KraCer = 'C:\lab\kra\kra-ad.cer'
)

$ErrorActionPreference = 'Stop'
$exp = 'C:\lab\export'
New-Item -ItemType Directory -Force -Path $exp | Out-Null
Write-Host "=== 2B-93-dc01-kra-publish on $env:COMPUTERNAME ==="

$report = New-Object System.Collections.Generic.List[string]
function Rec { param([string]$s) $report.Add($s); Write-Host "  $s" }

Clear-DnsClientCache
foreach ($h in @('dc01.lab.local', 'ca01.lab.local', 'srv01.lab.local')) {
    $a = [System.Net.Dns]::GetHostAddresses($h) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } |
        ForEach-Object { $_.IPAddressToString }
    Rec ("{0} -> {1}" -f $h, ($a -join ','))
}

$cfg = (Get-ADRootDSE).configurationNamingContext
$kraBase = "CN=KRA,CN=Public Key Services,CN=Services,$cfg"
$objs = @(Get-ADObject -SearchBase $kraBase -Filter * -Properties userCertificate, cACertificate, displayName -ErrorAction Stop)
Rec "kra_object_count=$($objs.Count)"

$found = $false
foreach ($o in $objs) {
    $u = @($o.userCertificate)
    $c = @($o.cACertificate)
    Rec ("{0}: userCertificate={1} cACertificate={2}" -f $o.DistinguishedName, $u.Count, $c.Count)
    foreach ($blob in ($u + $c)) {
        if ($null -eq $blob) { continue }
        $x = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, $blob)
        Rec ("  subject={0} thumb={1} notAfter={2}" -f $x.Subject, $x.Thumbprint, $x.NotAfter)
        if ($x.Subject -like '*CN=Administrator*') { $found = $true }
    }
}

if (-not $found) {
    if (-not (Test-Path $KraCer)) { throw "KRA certificate file missing: $KraCer" }
    Rec 'no KRA certificate in AD, publishing'
    $pub = (& certutil -dspublish -f $KraCer KRA 2>&1) -join [Environment]::NewLine
    foreach ($l in ($pub -split "`n")) { Rec ("  $l") }
    Start-Sleep -Seconds 2
    $objs = @(Get-ADObject -SearchBase $kraBase -Filter * -Properties userCertificate, cACertificate -ErrorAction Stop)
    foreach ($o in $objs) {
        Rec ("{0}: userCertificate={1} cACertificate={2}" -f $o.DistinguishedName, @($o.userCertificate).Count, @($o.cACertificate).Count)
        foreach ($blob in (@($o.userCertificate) + @($o.cACertificate))) {
            if ($null -eq $blob) { continue }
            $x = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, $blob)
            Rec ("  subject={0} thumb={1}" -f $x.Subject, $x.Thumbprint)
            if ($x.Subject -like '*CN=Administrator*') { $found = $true }
        }
    }
}

Set-Content -Path "$exp\2B-kra-ad.txt" -Value ($report -join [Environment]::NewLine) -Encoding UTF8
Write-Host "RESULT: KRA_AD_PUBLISHED found=$found"
