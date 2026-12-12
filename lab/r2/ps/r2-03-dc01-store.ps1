<#
r2-03-dc01-store.ps1
Dump the DC local NTAuth store (the store the KDC reads) plus the AD
NTAuthCertificates attribute, so a poll can tell whether an AD write reached
the local store. Parameter: -Tag <label>
#>
param([string]$Tag = 'poll')
$ErrorActionPreference = 'Continue'
$key = 'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuth\Certificates'
Write-Host ("== {0} tag={1} time={2} ==" -f $env:COMPUTERNAME, $Tag, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
$subs = @(Get-ChildItem $key -ErrorAction SilentlyContinue)
Write-Host ("LOCAL_COUNT={0}" -f $subs.Count)
foreach ($s in $subs) {
    $blob = (Get-ItemProperty $s.PSPath -Name Blob -ErrorAction SilentlyContinue).Blob
    $subject = ''
    if ($blob) { try { $subject = ([Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$blob)).Subject } catch {} }
    Write-Host ("  LOCAL {0} {1}" -f $s.PSChildName, $subject)
}
$cfg = (Get-ADRootDSE).configurationNamingContext
$ad = Get-ADObject "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$cfg" -Properties cACertificate
$certs = @($ad.cACertificate)
Write-Host ("AD_COUNT={0}" -f $certs.Count)
foreach ($c in $certs) {
    $x = [Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$c)
    Write-Host ("  AD {0} {1}" -f $x.Thumbprint, $x.Subject)
}
Write-Host ("AEPOLICY={0}" -f ((Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\AutoEnrollment' -Name AEPolicy -ErrorAction SilentlyContinue).AEPolicy))
Write-Host ("CERTPROPSVC={0}" -f (Get-Service CertPropSvc -ErrorAction SilentlyContinue).Status)
Write-Host "RESULT: R2_STORE_DUMP_OK"
