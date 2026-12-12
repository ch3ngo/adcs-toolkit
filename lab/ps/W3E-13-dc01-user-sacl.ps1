<#
W3E-13-dc01-user-sacl.ps1
Adds (or removes) a Success audit ACE on the two user objects the block touches so
that a directory attribute write produces 5136. Without an object SACL the
"Directory Service Changes" audit policy alone produces nothing for user objects,
which is why the ESC9 run left no 5136 behind.

  -Action add | remove
Audit: Everyone, Success, WriteProperty (all properties) on CN=Bob and CN=Alice.
#>
param([ValidateSet('add','remove')][string]$Action = 'add')

$ErrorActionPreference = "Stop"
Import-Module ActiveDirectory
$targets = @('CN=Bob,CN=Users,DC=lab,DC=local', 'CN=Alice,CN=Users,DC=lab,DC=local')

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
            $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')   # Everyone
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
    (Get-Acl "AD:$dn").GetAuditRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
      ForEach-Object { Write-Host ("  {0} {1} {2}" -f $_.IdentityReference, $_.ActiveDirectoryRights, $_.AuditFlags) }
}
Write-Host 'RESULT: W3E13_OK'
