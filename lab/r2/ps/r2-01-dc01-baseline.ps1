<#
r2-01-dc01-baseline.ps1
R2 preflight: autoenrollment policy, NTAuth local store, AD NTAuth, audit
settings, Certificate Propagation state, and the R2 template/key state.
Run on DC01 as local Administrator (domain admin on this host).
#>
$ErrorActionPreference = 'Continue'
$out = 'C:\lab\export\r2\01-baseline.txt'
New-Item -ItemType Directory -Force -Path (Split-Path $out) | Out-Null
$L = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $L.Add($s); Write-Host $s }
function Reg { param([string]$p,[string]$n) (Get-ItemProperty -Path $p -Name $n -ErrorAction SilentlyContinue).$n }

Say ("== host={0} time={1} ==" -f $env:COMPUTERNAME, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))

Say "`n== OS =="
Say ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | Select-Object ProductName,CurrentBuildNumber,UBR | Format-List | Out-String).Trim())

Say "`n== autoenrollment policy registry (policy and non-policy) =="
foreach ($p in @(
  'HKLM:\SOFTWARE\Policies\Microsoft\SystemCertificates\AutoEnrollment',
  'HKLM:\SOFTWARE\Microsoft\SystemCertificates\AutoEnrollment',
  'HKLM:\SOFTWARE\Policies\Microsoft\SystemCertificates',
  'HKLM:\SOFTWARE\Microsoft\Cryptography\AutoEnrollment')) {
    Say "-- $p"
    if (Test-Path $p) { (Get-ItemProperty $p | Format-List | Out-String).Trim() | ForEach-Object { Say $_ } }
    else { Say 'ABSENT' }
}
Say ("AEPolicy(policy)={0}" -f (Reg 'HKLM:\SOFTWARE\Policies\Microsoft\SystemCertificates\AutoEnrollment' 'AEPolicy'))
Say ("AEPolicyFlags(policy)={0}" -f (Reg 'HKLM:\SOFTWARE\Policies\Microsoft\SystemCertificates\AutoEnrollment' 'AEPolicyFlags'))
Say ("AEPolicy(nonpolicy)={0}" -f (Reg 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\AutoEnrollment' 'AEPolicy'))

Say "`n== admx: which policy writes AEPolicy =="
$hits = Select-String -Path 'C:\Windows\PolicyDefinitions\*.admx' -Pattern 'AEPolicy' -SimpleMatch -ErrorAction SilentlyContinue
if ($hits) { $hits | ForEach-Object { Say ("{0}:{1}: {2}" -f $_.Filename, $_.LineNumber, $_.Line.Trim()) } } else { Say 'NO_ADMX_HIT' }
$hits2 = Select-String -Path 'C:\Windows\PolicyDefinitions\en-US\*.adml' -Pattern 'Auto-Enrollment' -ErrorAction SilentlyContinue
if ($hits2) { $hits2 | Select-Object -First 6 | ForEach-Object { Say ("{0}:{1}: {2}" -f $_.Filename, $_.LineNumber, $_.Line.Trim()) } }

Say "`n== Certificate Propagation / autoenrollment services and tasks =="
Get-Service CertPropSvc, CryptSvc, CertSvc -ErrorAction SilentlyContinue |
  Select-Object Name, Status, StartType | Format-Table -AutoSize | Out-String | ForEach-Object { Say $_.Trim() }
Get-ScheduledTask -TaskPath '\Microsoft\Windows\CertificateServicesClient\*' -ErrorAction SilentlyContinue |
  Select-Object TaskName, State | Format-Table -AutoSize | Out-String | ForEach-Object { Say $_.Trim() }

Say "`n== gpresult: applied GPOs (computer) =="
(gpresult /r /scope:computer 2>&1 | Out-String) | ForEach-Object { Say $_ }

Say "`n== local NTAuth store (registry, one subkey per thumbprint) =="
$k = 'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuth\Certificates'
if (Test-Path $k) {
    Say ("subkey_count={0}" -f (Get-ChildItem $k -ErrorAction SilentlyContinue).Count)
    Get-ChildItem $k -ErrorAction SilentlyContinue | ForEach-Object { Say ("  {0}" -f $_.PSChildName) }
} else { Say 'LOCAL_NTAUTH_KEY_ABSENT' }
Say "-- certutil -store -enterprise NTAuth"
(certutil -store -enterprise NTAuth 2>&1 | Out-String) | ForEach-Object { Say $_ }

Say "`n== AD NTAuthCertificates =="
$cfg = (Get-ADRootDSE).configurationNamingContext
$ad = Get-ADObject "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$cfg" -Properties cACertificate
$certs = @($ad.cACertificate)
Say ("AD_CA_COUNT={0}" -f $certs.Count)
foreach ($c in $certs) {
    $x = [Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$c)
    Say ("  thumb={0} subject={1}" -f $x.Thumbprint, $x.Subject)
}

Say "`n== audit policy (object access / registry) =="
(auditpol /get /category:* 2>&1 | Select-String -Pattern 'Registry|Object Access|Certification' | Out-String) | ForEach-Object { Say $_ }
Say ("AuditRegistry(reg)={0}" -f (Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'AuditBaseObjects'))

Say "`n== CA / templates of interest =="
Say ("CertSvc={0}" -f (Get-Service CertSvc -ErrorAction SilentlyContinue).Status)
$tpls = Get-ADObject -SearchBase "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg" -LDAPFilter '(objectClass=pKICertificateTemplate)' -Properties displayName,msPKI-Certificate-Name-Flag,msPKI-Enrollment-Flag,msPKI-Template-Schema-Version,msPKI-RA-Signature,flags,msPKI-Certificate-Application-Policy,pKIExtendedKeyUsage
foreach ($name in @('ESC1-SAN','ESC3-Agent','SubCA','W3B10-800-v1-ra0','W3B10-n800-v2-ra1','ESC4-Writable','User')) {
    $t = $tpls | Where-Object { $_.displayName -eq $name } | Select-Object -First 1
    if ($t) {
        Say ("{0}: nameFlag=0x{1:X} enrollFlag=0x{2:X} schema={3} raSig={4} flags=0x{5:X} appPolicy={6}" -f `
            $name, [int]$t.'msPKI-Certificate-Name-Flag', [int]$t.'msPKI-Enrollment-Flag', `
            $t.'msPKI-Template-Schema-Version', $t.'msPKI-RA-Signature', [int]$t.flags, ($t.'msPKI-Certificate-Application-Policy' -join ','))
    } else { Say ("{0}: NOT PRESENT" -f $name) }
}

Say "`n== ESC5 ACLs (quick) =="
(Get-Acl "AD:CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$cfg").Access |
  Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference -notmatch 'NT AUTHORITY|BUILTIN|Enterprise Admins|Domain Admins|Everyone' } |
  ForEach-Object { Say ("NTAuth ACE: {0} {1} {2}" -f $_.IdentityReference, $_.ActiveDirectoryRights, $_.ObjectType) }

Say "`nRESULT: R2_BASELINE_OK"
$L -join "`r`n" | Set-Content -Path $out -Encoding UTF8
