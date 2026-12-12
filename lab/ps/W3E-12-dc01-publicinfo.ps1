<#
W3E-12-dc01-publicinfo.ps1
Grant / revoke a single "Public-Information" property-set ACE (Exchange's
recipient-management right) for carol on CN=Bob, to answer open question 33:
does that property set still include altSecurityIdentities (and mail) on
Server 2022?

  -Action grant | revoke | status
GUID e48d0154-bcf8-11d1-8702-00c04fb96050 = Public-Information property set
(Microsoft Exchange recipient management). The lab then has carol, who holds no
other right on bob, attempt to write altSecurityIdentities and mail.
#>
param([ValidateSet('grant','revoke','status')][string]$Action = 'status')

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$piGuid = [guid]'e48d0154-bcf8-11d1-8702-00c04fb96050'
$bobDN = 'CN=Bob,CN=Users,DC=lab,DC=local'
$carol = Get-ADUser carol
$carolSid = $carol.SID

function Show-Aces {
    $acl = Get-Acl "AD:$bobDN"
    $acl.Access | Where-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $carolSid } |
      ForEach-Object { Write-Host ("{0} | {1} | objType={2} | inherited={3}" -f $_.ActiveDirectoryRights, $_.AccessControlType, $_.ObjectType, $_.IsInherited) }
    if (-not ($acl.Access | Where-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $carolSid })) { Write-Host '(no ACE for carol)' }
}

if ($Action -eq 'status') { Show-Aces; Write-Host 'RESULT: W3E12_OK'; return }

$de = [ADSI]"LDAP://$bobDN"
$acl = $de.ObjectSecurity
$existing = @($acl.Access | Where-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $carolSid -and $_.ObjectType -eq $piGuid })
if ($Action -eq 'grant') {
    if ($existing.Count -eq 0) {
        $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $carolSid, 'WriteProperty', 'Allow', $piGuid)
        $acl.AddAccessRule($ace)
        $de.ObjectSecurity = $acl
        $de.CommitChanges()
        Write-Host 'granted carol WriteProperty on Public-Information on CN=Bob'
    } else { Write-Host 'Public-Information ACE already present' }
} elseif ($Action -eq 'revoke') {
    foreach ($a in $existing) { [void]$acl.RemoveAccessRuleSpecific($a) }
    $de.ObjectSecurity = $acl
    $de.CommitChanges()
    Write-Host 'revoked the Public-Information ACE for carol'
}
Show-Aces
Write-Host 'RESULT: W3E12_OK'
