param([string]$Tag = 'baseline')
$ErrorActionPreference = 'Continue'
$kdc = 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc'
$sch = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel'

"=== DC mapping state, DC01, tag=$Tag ==="
"time            : $((Get-Date).ToString('s'))"
$nt = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
"build           : $($nt.CurrentBuildNumber).$($nt.UBR)"
$scbe = (Get-ItemProperty -Path $kdc -Name StrongCertificateBindingEnforcement -ErrorAction SilentlyContinue).StrongCertificateBindingEnforcement
if ($null -eq $scbe) { "SCBE            : ABSENT" } else { "SCBE            : $scbe" }
$cmm = (Get-ItemProperty -Path $sch -Name CertificateMappingMethods -ErrorAction SilentlyContinue).CertificateMappingMethods
if ($null -eq $cmm) { "CMM             : ABSENT" } else { ("CMM             : {0} (0x{1:X})" -f $cmm, $cmm) }
"kdc service     : $((Get-Service kdc).Status)"
$ad = Get-ADUser administrator -Properties objectSid
"administrator SID: $($ad.objectSid.Value)"
$a = Get-ADUser alice -Properties objectSid
"alice SID        : $($a.objectSid.Value)"
$cfg = (Get-ADRootDSE).configurationNamingContext
$dn = "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"
"--- pKIEnrollmentService DACL ---"
$acl = Get-Acl -Path "AD:\$dn"
"sd sddl         : $($acl.Sddl)"
$sd = ([ADSI]"LDAP://$dn").psbase.ObjectSecurity
$bin = $sd.GetSecurityDescriptorBinaryForm()
$h = [System.Security.Cryptography.SHA256]::Create().ComputeHash($bin)
"sd length       : $($bin.Length)"
"sd sha256       : $((($h | ForEach-Object { $_.ToString('x2') }) -join ''))"
$ca = Get-ADObject -Identity $dn -Properties certificateTemplates
"published tpl   : $(@($ca.certificateTemplates) -join ',')"
"--- template attributes ---"
foreach ($name in 'SubCA','User') {
    $t = Get-ADObject -Identity "CN=$name,CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg" -Properties msPKI-Certificate-Name-Flag,msPKI-Enrollment-Flag,'msPKI-Template-Schema-Version',pKIExtendedKeyUsage,'msPKI-Certificate-Application-Policy',flags
    "template         : $name"
    "  name flag      : $($t.'msPKI-Certificate-Name-Flag')"
    "  enroll flag    : $($t.'msPKI-Enrollment-Flag')"
    "  template flags : $($t.flags) (0x{0:X})" -f [int]$t.flags
    "  schema         : $($t.'msPKI-Template-Schema-Version')"
    "  EKU            : $(@($t.pKIExtendedKeyUsage) -join ',')"
    "  app policy     : $(@($t.'msPKI-Certificate-Application-Policy') -join ',')"
}
'RESULT: DC_MAPPING_DONE'
