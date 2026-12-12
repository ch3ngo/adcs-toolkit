<#
W3E-01-dc01-baseline.ps1  (lean, block 5)
Baseline for H19 / ESC9 / ESC10 / ESC14 on DC01. Fast: no schema enumeration.
  - build, SCBE, CMM, time
  - Root / enterprise NTAuth / enterprise Root (certutil + registry)
  - ProtectedRoots policy
  - dsacls of CN=Certification Authorities and CN=NTAuthCertificates
  - cACertificate counts of both AD objects
  - alice's ACEs on CN=Bob (dsacls), UPNs, altSecurityIdentities, mail
  - KDC operational channel + audit subcategory
Writes C:\lab\export\h19\.
#>
param([string]$Out = 'C:\lab\export\h19')

$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$conf = 'CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local'
$caDN = "CN=Certification Authorities,$conf"
$ntDN = "CN=NTAuthCertificates,$conf"

$f = "$Out\01-build-mapping.txt"
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$scbe = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc' -Name StrongCertificateBindingEnforcement -ErrorAction SilentlyContinue).StrongCertificateBindingEnforcement
$cmm  = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel' -Name CertificateMappingMethods -ErrorAction SilentlyContinue).CertificateMappingMethods
@(
  "CurrentBuildNumber=$($cv.CurrentBuildNumber) UBR=$($cv.UBR) ProductName=$($cv.ProductName)",
  "StrongCertificateBindingEnforcement = " + $(if ($null -eq $scbe) { 'ABSENT' } else { $scbe }),
  "CertificateMappingMethods            = " + $(if ($null -eq $cmm) { 'ABSENT (default 0x18)' } else { ('0x{0:X}' -f $cmm) }),
  "Kdc service = " + (Get-Service kdc).Status,
  "System time UTC = " + (Get-Date).ToUniversalTime().ToString('s')
) | Set-Content $f

certutil -store Root 2>&1 | Out-File "$Out\02-store-root.txt" -Encoding utf8
certutil -store -enterprise NTAuth 2>&1 | Out-File "$Out\02-store-ntauth.txt" -Encoding utf8
certutil -viewstore -enterprise NTAuth 2>&1 | Out-File "$Out\02-viewstore-ntauth.txt" -Encoding utf8

reg.exe query 'HKLM\SOFTWARE\Microsoft\EnterpriseCertificates' /s 2>&1 | Out-File "$Out\03-enterprise-reg.txt" -Encoding utf8
reg.exe query 'HKLM\SOFTWARE\Policies\Microsoft\SystemCertificates\Root\ProtectedRoots' /s 2>&1 | Out-File "$Out\03-protectedroots.txt" -Encoding utf8
$lines = @()
foreach ($p in @('HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\Root\Certificates','HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuth\Certificates','HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\CA\Certificates')) {
  $n = 0; if (Test-Path $p) { $n = @(Get-ChildItem $p -ErrorAction SilentlyContinue).Count }
  $lines += "$p -> $n"
}
$lines | Add-Content "$Out\03-enterprise-reg.txt"
$rootCount = @(Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue).Count
Add-Content "$Out\03-enterprise-reg.txt" "cert:\LocalMachine\Root count -> $rootCount"

dsacls $caDN 2>&1 | Out-File "$Out\04-acl-certauth.txt" -Encoding utf8
dsacls $ntDN 2>&1 | Out-File "$Out\04-acl-ntauth.txt" -Encoding utf8

$cnt = foreach ($dn in @($caDN, $ntDN)) {
  $e = [ADSI]"LDAP://$dn"
  $n = $e.Properties['cACertificate'].Count
  "$dn count=$n"
  for ($i = 0; $i -lt $n; $i++) {
    $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (,([byte[]]$e.Properties['cACertificate'][$i]))
    "   thumb=$($c.Thumbprint) subj=$($c.Subject)"
  }
}
$cnt | Out-File "$Out\04-container-counts.txt" -Encoding utf8

$bob = [ADSI]"LDAP://CN=Bob,CN=Users,DC=lab,DC=local"
$alice = [ADSI]"LDAP://CN=Alice,CN=Users,DC=lab,DC=local"
@(
  "bob UPN=" + $bob.Properties['userPrincipalName'].Value,
  "bob mail=" + $bob.Properties['mail'].Value,
  "bob altSecurityIdentities=" + (@($bob.Properties['altSecurityIdentities'].Value) -join ' ; '),
  "alice UPN=" + $alice.Properties['userPrincipalName'].Value,
  "alice mail=" + $alice.Properties['mail'].Value
) | Out-File "$Out\05-identities.txt" -Encoding utf8
dsacls 'CN=Bob,CN=Users,DC=lab,DC=local' 2>&1 | Out-File "$Out\05-bob-dsacls.txt" -Encoding utf8
dsacls 'CN=Alice,CN=Users,DC=lab,DC=local' 2>&1 | Out-File "$Out\05-alice-dsacls.txt" -Encoding utf8

$audit = @()
foreach ($c in @('Microsoft-Windows-Kerberos-Key-Distribution-Center/Operational','Security','System')) {
  try { $l = Get-WinEvent -ListLog $c -ErrorAction Stop; $audit += ("{0}: enabled={1} records={2}" -f $l.LogName, $l.IsEnabled, $l.RecordCount) }
  catch { $audit += ("{0}: NOT PRESENT" -f $c) }
}
$audit += (auditpol /get /subcategory:"Directory Service Changes" 2>&1 | Out-String)
$audit | Out-File "$Out\06-audit.txt" -Encoding utf8

Get-Content "$Out\01-build-mapping.txt"
Get-Content "$Out\04-container-counts.txt"
Get-Content "$Out\05-identities.txt"
Write-Host 'RESULT: W3E01_OK'
