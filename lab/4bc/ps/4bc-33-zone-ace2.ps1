<#
4bc-33-zone-ace2.ps1 - minimal, log-file based.
Actions: grant | revoke | audit-on | audit-off | status
#>
param([string]$Action = 'status', [string]$Tag = 'x')
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null
$log = "C:\lab\export\4bc-zone-ace2-$Tag.txt"
function L($s) { $s | Add-Content $log -Encoding UTF8 }
try {
    $zoneDn = 'DC=lab.local,CN=MicrosoftDNS,DC=DomainDnsZones,DC=lab,DC=local'
    $guid = [guid]'675a15fe-3b70-11d2-90cc-00c04fd91ab1'
    L ("start action=$Action " + (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
    $sid = (New-Object System.Security.Principal.NTAccount('LAB','alice')).Translate([System.Security.Principal.SecurityIdentifier])
    L ("alice_sid=" + $sid.Value)
    $de = [ADSI]"LDAP://$zoneDn"
    $acl = $de.ObjectSecurity
    L ("acl_type=" + $acl.GetType().Name)
    $aliceAces = @($acl.Access | Where-Object {
        try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid } catch { $false }
    })
    L ("alice_aces=" + $aliceAces.Count)
    if ($Action -eq 'grant') {
        if (@($aliceAces | Where-Object { $_.ObjectType -eq $guid }).Count -eq 0) {
            $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid, 'WriteProperty', 'Allow', $guid)
            $acl.AddAccessRule($ace)
            $de.ObjectSecurity = $acl
            $de.CommitChanges()
            L 'granted'
        } else { L 'already_present' }
    } elseif ($Action -eq 'revoke') {
        $t = @($aliceAces | Where-Object { $_.ObjectType -eq $guid })
        foreach ($a in $t) { [void]$acl.RemoveAccessRuleSpecific($a) }
        $de.ObjectSecurity = $acl
        $de.CommitChanges()
        L ("revoked=" + $t.Count)
    } elseif ($Action -eq 'audit-on') {
        $rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule($sid, 'WriteProperty', 'Success', $guid)
        $acl.AddAuditRule($rule)
        $de.ObjectSecurity = $acl
        $de.CommitChanges()
        L 'audit_added'
    } elseif ($Action -eq 'audit-off') {
        $t = @($acl.Audit | Where-Object { try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid } catch { $false } })
        foreach ($a in $t) { [void]$acl.RemoveAuditRuleSpecific($a) }
        $de.ObjectSecurity = $acl
        $de.CommitChanges()
        L ("audit_removed=" + $t.Count)
    }
    $acl2 = ([ADSI]"LDAP://$zoneDn").ObjectSecurity
    $after = @($acl2.Access | Where-Object { try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid } catch { $false } })
    L ("alice_aces_after=" + $after.Count)
    foreach ($a in $after) { L ("  " + $a.ActiveDirectoryRights + " " + $a.AccessControlType + " " + $a.ObjectType) }
    L 'RESULT: OK'
} catch {
    L ("ERROR: " + $_.Exception.Message)
    if ($_.Exception.InnerException) { L ("INNER: " + $_.Exception.InnerException.Message) }
}
