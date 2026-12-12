<#
W3G-33-dc01-shadow-sacl.ps1
SACL for Q37, same pattern as ps/W3E-13-dc01-user-sacl.ps1: Everyone Success
WriteProperty on CN=Bob and CN=SRV01 so msDS-KeyCredentialLink writes produce
5136. Idempotent.
#>
param([ValidateSet('add','remove')][string]$Action = 'add')
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$targets = @('CN=Bob,CN=Users,DC=lab,DC=local','CN=SRV01,CN=Computers,DC=lab,DC=local')
foreach ($dn in $targets) {
    $acl = Get-Acl "AD:$dn"
    $rules = @($acl.GetAuditRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    if ($Action -eq 'add') {
        $has = $false
        foreach ($r in $rules) {
            if ($r.AuditFlags -band [System.Security.AccessControl.AuditFlags]::Success -and
                ($r.ActiveDirectoryRights -band [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty)) { $has = $true }
        }
        if (-not $has) {
            $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
            $rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule(
                $sid, [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty,
                [System.Security.AccessControl.AuditFlags]::Success)
            $acl.AddAuditRule($rule)
            Set-Acl -Path "AD:$dn" -AclObject $acl
            Write-Host "audit ACE added on $dn"
        } else { Write-Host "audit ACE already present on $dn" }
    } else {
        foreach ($r in $rules) {
            if ($r.AuditFlags -band [System.Security.AccessControl.AuditFlags]::Success) { $acl.RemoveAuditRuleSpecific($r) }
        }
        Set-Acl -Path "AD:$dn" -AclObject $acl
        Write-Host "audit ACE removed on $dn"
    }
    (Get-Acl "AD:$dn").GetAuditRules($true,$true,[System.Security.Principal.SecurityIdentifier]) |
      ForEach-Object { Write-Host ("  {0} {1} {2}" -f $_.IdentityReference, $_.ActiveDirectoryRights, $_.AuditFlags) }
}
Write-Host 'RESULT: SHADOW_SACL_DONE'
