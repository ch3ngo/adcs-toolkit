<#
4bc-33-zone-ace.ps1
Block 4bc row 33: grant/revoke alice WriteProperty on dNSProperty
(schemaIDGUID 675a15fe-3b70-11d2-90cc-00c04fd91ab1) on the lab.local DNS zone
object, and optionally add/remove an audit ACE that produces 5136 on the zone.
Run on DC01. Writes C:\lab\export\4bc-zone-ace-<tag>.txt.
#>
param(
    [ValidateSet('grant','revoke','status','audit-on','audit-off')][string]$Action = 'status',
    [string]$Tag = 'x'
)
$ErrorActionPreference = 'Continue'
$zoneDn = 'DC=lab.local,CN=MicrosoftDNS,DC=DomainDnsZones,DC=lab,DC=local'
$dnsPropertyGuid = [guid]'675a15fe-3b70-11d2-90cc-00c04fd91ab1'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null
$alice = Get-ADUser alice
$de = [ADSI]"LDAP://$zoneDn"
Say ("zone=$zoneDn action=$Action time=" + (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
function Show-Alice {
    $acl = (Get-Acl "AD:$zoneDn")
    $aces = @($acl.Access | Where-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $alice.SID })
    Say ("alice_ace_count=" + $aces.Count)
    foreach ($a in $aces) { Say ("  " + $a.ActiveDirectoryRights + " " + $a.AccessControlType + " " + $a.ObjectType) }
}
switch ($Action) {
    'grant' {
        $acl = $de.ObjectSecurity
        $existing = @($acl.Access | Where-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $alice.SID -and $_.ObjectType -eq $dnsPropertyGuid })
        if ($existing.Count -eq 0) {
            $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($alice.SID, 'WriteProperty', 'Allow', $dnsPropertyGuid)
            $acl.AddAccessRule($ace)
            $de.ObjectSecurity = $acl
            $de.CommitChanges()
            Say 'granted alice WriteProperty dNSProperty'
        } else { Say 'ACE already present' }
    }
    'revoke' {
        $acl = $de.ObjectSecurity
        $existing = @($acl.Access | Where-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $alice.SID -and $_.ObjectType -eq $dnsPropertyGuid })
        foreach ($a in $existing) { [void]$acl.RemoveAccessRuleSpecific($a) }
        $de.ObjectSecurity = $acl
        $de.CommitChanges()
        Say ("revoked " + $existing.Count + " ACE(s)")
    }
    'audit-on' {
        $acl = $de.ObjectSecurity
        $rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule($alice.SID, 'WriteProperty', 'Success', $dnsPropertyGuid)
        $acl.AddAuditRule($rule)
        $de.ObjectSecurity = $acl
        $de.CommitChanges()
        Say 'added success audit ACE for alice WriteProperty dNSProperty'
    }
    'audit-off' {
        $acl = $de.ObjectSecurity
        $existing = @($acl.Audit | Where-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $alice.SID })
        foreach ($a in $existing) { [void]$acl.RemoveAuditRuleSpecific($a) }
        $de.ObjectSecurity = $acl
        $de.CommitChanges()
        Say ("removed " + $existing.Count + " audit ACE(s)")
    }
}
Show-Alice
Say 'RESULT: 4BC33_ACE_OK'
$report | Set-Content "C:\lab\export\4bc-zone-ace-$Tag.txt" -Encoding UTF8
Write-Host "WROTE C:\lab\export\4bc-zone-ace-$Tag.txt"
