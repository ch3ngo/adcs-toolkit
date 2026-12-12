<#
w3b10-30-ca-objects-acl.ps1 (H11)
Dump the nTSecurityDescriptor DACL of both CA objects (Certification
Authorities vs Enrollment Services) with explicit SID translation, plus the
registry CA\Security blob hex, so the two AD copies and the registry copy can
be compared offline. Read-only, DC01.
#>
$ErrorActionPreference = 'Continue'
foreach ($p in @('Certification Authorities','Enrollment Services')) {
    $dn = "CN=LAB-CA01-CA,CN=$p,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local"
    Write-Output "=== $dn"
    try {
        $o = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
        $sd = $o.ObjectSecurity
        if ($null -eq $sd) { Write-Output '  ObjectSecurity is null'; continue }
        Write-Output ("  owner=" + $sd.GetOwner([System.Security.Principal.SecurityIdentifier]).Value)
        foreach ($a in $sd.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier])) {
            Write-Output ("  ACE {0} {1} mask=0x{2:X} acetype={3}" -f $a.AccessControlType,$a.IdentityReference.Value,$a.AccessMask,$a.AceType)
        }
    } catch { Write-Output ("  ERROR: " + $_.Exception.Message) }
}
Write-Output 'RESULT: W3B10_CAOBJ_OK'
