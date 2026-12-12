# h1-02b-probe-clone.ps1 - find which template attributes ADSI refuses on create.
$ErrorActionPreference = 'Continue'
$cfg = (Get-ADRootDSE).configurationNamingContext
$base = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$srcDn = (Get-ADObject -SearchBase $base -Filter "name -eq 'User'").DistinguishedName
$src = Get-ADObject -Identity $srcDn -Properties *
$name = 'H1-Probe'
$dn = "CN=$name,$base"
$old = Get-ADObject -SearchBase $base -Filter "name -eq '$name'" -ErrorAction SilentlyContinue
if ($old) { Remove-ADObject -Identity $old.DistinguishedName -Confirm:$false; 'removed old probe' }
$parent = [adsi]"LDAP://$base"
$new = $parent.Create('pKICertificateTemplate', "CN=$name")
$new.Put('displayName', $name)
$new.SetInfo()
'created bare object'
$attrNames = 'flags','revision','description','pKIDefaultKeySpec','pKIKeyUsage','pKIMaxIssuingDepth',
    'pKICriticalExtensions','pKIExtendedKeyUsage','pKIExpirationPeriod','pKIOverlapPeriod','pKIDefaultCSPs',
    'msPKI-Certificate-Name-Flag','msPKI-Certificate-Application-Policy','msPKI-Certificate-Policy',
    'msPKI-Enrollment-Flag','msPKI-Private-Key-Flag','msPKI-RA-Signature','msPKI-RA-Application-Policies',
    'msPKI-RA-Policies','msPKI-Supersede-Templates','msPKI-Minimal-Key-Size',
    'msPKI-Template-Schema-Version','msPKI-Template-Minor-Revision'
foreach ($ln in $attrNames) {
    $v = $src.$ln
    if ($null -eq $v) { continue }
    if ($v -is [Microsoft.ActiveDirectory.Management.ADPropertyValueCollection]) { $v = @($v) }
    $t = if ($v -is [byte[]]) { 'byte[]' } elseif ($v -is [array]) { 'array:' + $v.GetType().Name } else { $v.GetType().Name }
    $o = [adsi]"LDAP://$dn"
    try {
        $o.Put($ln, $v); $o.SetInfo(); "OK   $ln ($t) = $v"
    } catch {
        "FAIL $ln ($t) = $v :: $($_.Exception.Message)"
    }
}
'--- final ---'
$t2 = Get-ADObject -Identity $dn -Properties *
"attrs=" + (($t2.PSObject.Properties.Name | Sort-Object) -join ',')
'~DONE'
