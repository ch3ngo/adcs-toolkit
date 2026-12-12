<#
W3E-10-dc01-attack-setup.ps1
Lab preconditions for ESC9 / ESC10 / ESC14 on DC01 (block 5). Idempotent.
  1. alice GenericWrite on CN=Bob                (ESC9: alice rewrites bob's UPN)
  2. alice GenericWrite on CN=Alice              (ESC10 case 2: self-write of the UPN)
     An attribute-level WriteProperty ACE on userPrincipalName did not grant the
     write on this build (build-log, wave 3 block 5), so GenericWrite is used.
     $upnGuid below is only kept for reference; no ACE is scoped to it.
  3. bob Enroll on ESC9-NoSecExt                 (the victim has to be able to enrol)
  4. alice keeps WriteProperty altSecurityIdentities and mail on CN=Bob (from wave 2A)
Prints the resulting ACEs and the current UPNs. Restore by rolling DC01 back to
the esc-full snapshot (the block does that at the end).
#>
param([switch]$StatusOnly)

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$upnGuid = [guid]'bf9679f1-0de6-11d0-a285-00aa003049e2'   # userPrincipalName
$enrollGuid = [guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55' # Certificate-Enrollment

$alice = Get-ADUser alice -Properties DistinguishedName
$bob = Get-ADUser bob -Properties DistinguishedName

function HasAce($dn, $sid, $rights, $objectType = [guid]::Empty) {
    $acl = Get-Acl "AD:$dn"
    foreach ($a in $acl.Access) {
        if ($a.IdentityReference.Value -eq $sid -and $a.AccessControlType -eq 'Allow' -and
            ($a.ActiveDirectoryRights -band $rights) -eq $rights -and
            ($objectType -eq [guid]::Empty -or $a.ObjectType -eq $objectType)) { return $true }
    }
    return $false
}

function AddAce($dn, $sid, $rights, $objectType = [guid]::Empty, $inheritance = 'None') {
    $acl = Get-Acl "AD:$dn"
    $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier($sid)),
        $rights, 'Allow', $objectType, $inheritance)
    $acl.AddAccessRule($ace)
    Set-Acl -Path "AD:$dn" -AclObject $acl
}

$aliceSid = $alice.SID.Value

if (-not $StatusOnly) {
    if (-not (HasAce $bob.DistinguishedName $aliceSid ([System.DirectoryServices.ActiveDirectoryRights]::GenericWrite))) {
        AddAce $bob.DistinguishedName $aliceSid ([System.DirectoryServices.ActiveDirectoryRights]::GenericWrite)
        Write-Host 'added alice GenericWrite on CN=Bob'
    } else { Write-Host 'alice GenericWrite on CN=Bob already present' }

    if (-not (HasAce $alice.DistinguishedName $aliceSid ([System.DirectoryServices.ActiveDirectoryRights]::GenericWrite))) {
        AddAce $alice.DistinguishedName $aliceSid ([System.DirectoryServices.ActiveDirectoryRights]::GenericWrite)
        Write-Host 'added alice GenericWrite on CN=Alice (self, for the ESC10 UPN write)'
    } else { Write-Host 'alice GenericWrite on CN=Alice already present' }

    # Enroll ACE for bob on the ESC9 template
    $tplDN = (Get-ADObject -SearchBase 'CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local' -Filter { name -eq 'ESC9-NoSecExt' }).DistinguishedName
    if (-not (HasAce $tplDN $bob.SID.Value ([System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight) $enrollGuid)) {
        AddAce $tplDN $bob.SID.Value ([System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight) $enrollGuid
        Write-Host 'added bob Enroll on ESC9-NoSecExt'
    } else { Write-Host 'bob Enroll on ESC9-NoSecExt already present' }
}

Write-Host '--- alice ACEs on CN=Bob ---'
(Get-Acl ("AD:" + $bob.DistinguishedName)).Access | Where-Object { $_.IdentityReference.Value -match 'alice' -or $_.IdentityReference.Value -eq $aliceSid } |
  ForEach-Object { Write-Host ("{0} {1} objType={2}" -f $_.ActiveDirectoryRights, $_.AccessControlType, $_.ObjectType) }
Write-Host '--- alice ACEs on CN=Alice (self) ---'
(Get-Acl ("AD:" + $alice.DistinguishedName)).Access | Where-Object { $_.IdentityReference.Value -match 'alice' -or $_.IdentityReference.Value -eq $aliceSid } |
  ForEach-Object { Write-Host ("{0} {1} objType={2}" -f $_.ActiveDirectoryRights, $_.AccessControlType, $_.ObjectType) }
Write-Host '--- UPNs ---'
foreach ($u in @('alice','bob')) {
  $o = Get-ADUser $u -Properties userPrincipalName,mail,altSecurityIdentities
  Write-Host ("{0} UPN={1} mail={2} altSecIDs=[{3}]" -f $o.SamAccountName, $o.userPrincipalName, $o.mail, (@($o.altSecurityIdentities) -join ';'))
}
Write-Host 'RESULT: W3E10_OK'
