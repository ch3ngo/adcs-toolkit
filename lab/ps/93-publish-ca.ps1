<#
93-publish-ca.ps1
Publishes the CA certificate to Active Directory so that PKINIT works.

Why: certipy auth against a fresh CA failed with
  KDC_ERROR_CLIENT_NOT_TRUSTED (Reserved for PKINIT)
The DC only accepts a certificate for PKINIT when the issuing CA certificate is
in CN=NTAuthCertificates (the NTAuth store) in the Configuration partition, and
domain members need the root in their trust stores to build the chain. An
Enterprise Root CA normally publishes both at install time; when the CA role was
installed after the domain was up this did not happen reliably, so it is done
explicitly here. Idempotent.

Run as LAB\Administrator on CA01 (needs Enterprise Admin rights).
#>

$ErrorActionPreference = 'Stop'
$Out = 'C:\lab\export'
New-Item -ItemType Directory -Force -Path $Out, 'C:\lab\logs' | Out-Null
Start-Transcript -Path 'C:\lab\logs\93-publish-ca.log' -Append | Out-Null

$Cer = "C:\lab\LAB-CA01-CA.cer"

Write-Host "=== 93-publish-ca on $env:COMPUTERNAME ==="

Write-Host "--- export CA certificate ---"
& certutil -ca.cert $Cer | Out-Null
Get-Item $Cer | Select-Object FullName, Length | Format-List | Out-String | Write-Host

Write-Host "--- publish to NTAuth and RootCA (Configuration NC) ---"
& certutil -dspublish -f $Cer NTAuthCA
& certutil -dspublish -f $Cer RootCA

Write-Host "--- add to local machine Root store ---"
& certutil -addstore -f Root $Cer

Write-Host "--- verify NTAuth store ---"
& certutil -viewstore "ldap:///CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local?cACertificate?base?objectClass=certificationAuthority" |
    Out-String | Write-Host

Write-Host "--- enterprise store check ---"
& certutil -enterprise -store NTAuth | Out-String | Write-Host

Write-Host "RESULT: PUBLISH_CA_OK"
Stop-Transcript | Out-Null
