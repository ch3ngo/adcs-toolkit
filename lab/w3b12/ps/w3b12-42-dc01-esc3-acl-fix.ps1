<#
w3b12-42-dc01-esc3-acl-fix.ps1
Item 9: the ESC3-Agent request (RequestId 33) was "Denied by Policy Module",
i.e. the policy module found no Enroll right for LAB\alice. Dump the template
DACL; if alice has no allow-Enroll ACE, add one (lab-only change on the 707
branch, discarded by the esc-full restore) so the on-behalf-of request can be
captured.
#>
$ErrorActionPreference = 'Continue'
Import-Module ActiveDirectory -ErrorAction SilentlyContinue
$dn = 'CN=ESC3-Agent,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local'
$enroll = [guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'   # Certificate Enrollment extended right

$acl = Get-Acl -Path "AD:\$dn"
Write-Host '== DACL before =='
$acl.Access | ForEach-Object {
    Write-Host ("{0,-45} {1,-22} {2}" -f $_.IdentityReference, $_.ActiveDirectoryRights, $_.ObjectType)
}

$has = $acl.Access | Where-Object {
    $_.IdentityReference -match 'alice' -and $_.ActiveDirectoryRights.ToString() -match 'ExtendedRight' -and $_.ObjectType -eq $enroll
}
if ($has) {
    Write-Host 'alice already holds allow-Enroll (extended right)'
} else {
    Write-Host 'adding allow-Enroll for LAB\alice'
    $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        (New-Object System.Security.Principal.NTAccount('LAB\alice')),
        [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
        [System.Security.AccessControl.AccessControlType]::Allow,
        $enroll)
    $acl.AddAccessRule($rule)
    Set-Acl -Path "AD:\$dn" -AclObject $acl
    Write-Host 'DACL written'
}

$acl2 = Get-Acl -Path "AD:\$dn"
Write-Host '== DACL after =='
$acl2.Access | ForEach-Object {
    Write-Host ("{0,-45} {1,-22} {2}" -f $_.IdentityReference, $_.ActiveDirectoryRights, $_.ObjectType)
}
Write-Host "RESULT: R1_ESC3ACLFIX_DONE"
