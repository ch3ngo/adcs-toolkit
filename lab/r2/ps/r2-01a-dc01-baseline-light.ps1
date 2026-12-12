<#
r2-01a-dc01-baseline-light.ps1
R2 preflight, light: autoenrollment registry, NTAuth local store, AD NTAuth,
audit policy, Certificate Propagation service, template state. No gpresult and
no admx scan (separate scripts) to keep the guest load small.
Run on DC01.
#>
$ErrorActionPreference = 'Continue'
$out = 'C:\lab\export\r2\01a-baseline-light.txt'
New-Item -ItemType Directory -Force -Path (Split-Path $out) | Out-Null
$L = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $L.Add($s); Write-Host $s }
function Reg { param([string]$p,[string]$n) (Get-ItemProperty -Path $p -Name $n -ErrorAction SilentlyContinue).$n }

Say ("== host={0} time={1} ==" -f $env:COMPUTERNAME, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
$v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Say ("build={0}.{1}" -f $v.CurrentBuildNumber, $v.UBR)

Say "`n== autoenrollment registry =="
foreach ($p in @(
  'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\AutoEnrollment',
  'HKLM:\SOFTWARE\Microsoft\Cryptography\AutoEnrollment')) {
    Say ("-- {0}" -f $p)
    if (Test-Path $p) { Say ((Get-ItemProperty $p | Format-List | Out-String).Trim()) } else { Say 'ABSENT' }
}
Say ("AEPolicy(policy)={0}" -f (Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\AutoEnrollment' 'AEPolicy'))

Say "`n== services =="
(Get-Service CertPropSvc, CryptSvc, CertSvc, kdc | Select-Object Name, Status, StartType | Format-Table -AutoSize | Out-String).Trim() | ForEach-Object { Say $_ }
Say "`n== CertificateServicesClient tasks =="
(Get-ScheduledTask -TaskPath '\Microsoft\Windows\CertificateServicesClient\*' -ErrorAction SilentlyContinue | Select-Object TaskName, State | Format-Table -AutoSize | Out-String).Trim() | ForEach-Object { Say $_ }

Say "`n== local NTAuth store =="
$k = 'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuth\Certificates'
$subs = @(Get-ChildItem $k -ErrorAction SilentlyContinue)
Say ("subkey_count={0}" -f $subs.Count)
foreach ($s in $subs) {
    $blob = (Get-ItemProperty $s.PSPath -Name Blob -ErrorAction SilentlyContinue).Blob
    $subj = ''; if ($blob) { try { $subj = ([Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$blob)).Subject } catch {} }
    Say ("  {0} {1}" -f $s.PSChildName, $subj)
}
Say "`n== AD NTAuthCertificates =="
$cfg = (Get-ADRootDSE).configurationNamingContext
$ad = Get-ADObject "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$cfg" -Properties cACertificate
$certs = @($ad.cACertificate)
Say ("AD_CA_COUNT={0}" -f $certs.Count)
foreach ($c in $certs) {
    $x = [Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$c)
    Say ("  thumb={0} subject={1}" -f $x.Thumbprint, $x.Subject)
}

Say "`n== audit: Registry subcategory =="
(auditpol /get /subcategory:"Registry" 2>&1 | Out-String).Trim() | ForEach-Object { Say $_ }

Say "`n== templates of interest =="
$tpls = Get-ADObject -SearchBase "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg" -LDAPFilter '(objectClass=pKICertificateTemplate)' -Properties displayName,msPKI-Certificate-Name-Flag,msPKI-Enrollment-Flag,msPKI-Template-Schema-Version,msPKI-RA-Signature,flags
foreach ($name in @('ESC1-SAN','ESC3-Agent','SubCA','W3B10-800-v1-ra0','W3B10-n800-v2-ra1','ESC4-Writable','User')) {
    $t = $tpls | Where-Object { $_.displayName -eq $name } | Select-Object -First 1
    if ($t) {
        Say ("{0}: nameFlag=0x{1:X} enrollFlag=0x{2:X} schema={3} raSig={4} flags=0x{5:X}" -f `
            $name, [int]$t.'msPKI-Certificate-Name-Flag', [int]$t.'msPKI-Enrollment-Flag', `
            $t.'msPKI-Template-Schema-Version', $t.'msPKI-RA-Signature', [int]$t.flags)
    } else { Say ("{0}: NOT PRESENT" -f $name) }
}

Say "`n== NTAuth ACL (non-default allow ACEs) =="
(Get-Acl "AD:CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$cfg").Access |
  Where-Object { $_.AccessControlType -eq 'Allow' } |
  ForEach-Object { Say ("  {0} {1} {2}" -f $_.IdentityReference, $_.ActiveDirectoryRights, $_.ObjectType) }

Say "`nRESULT: R2_BASELINE_LIGHT_OK"
$L -join "`r`n" | Set-Content -Path $out -Encoding UTF8
