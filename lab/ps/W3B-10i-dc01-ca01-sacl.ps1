<#
W3B-10i-dc01-ca01-sacl.ps1 - why does the SACL not stick on CN=CA01?

Repeat the working InvokeSet path on CN=CA01 and print the SDDL before and
after, plus the .NET exception if the commit is rejected. Control: NTAuth,
which took the same write.
#>
param([string]$Mac)
$ErrorActionPreference = 'Continue'
$cfg = (Get-ADRootDSE).configurationNamingContext
$pks = "CN=Public Key Services,CN=Services,$cfg"
$targets = @(
    @{ Label = 'CA01 computer object'; Dn = 'CN=CA01,CN=Computers,DC=lab,DC=local' },
    @{ Label = 'NTAuthCertificates (control)'; Dn = "CN=NTAuthCertificates,$pks" }
)
$ace = '(AU;SAFA;0xD0023;;;WD)'

function Read-Sd([string]$dn) {
    $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    $s = New-Object System.DirectoryServices.DirectorySearcher($de)
    $s.SearchScope = 'Base'; $s.PageSize = 1
    $s.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl -bor
                       [System.DirectoryServices.SecurityMasks]::Sacl -bor
                       [System.DirectoryServices.SecurityMasks]::Owner
    $r = $s.FindOne()
    if (-not $r) { throw "no read $dn" }
    $bytes = [byte[]]$r.Properties['ntsecuritydescriptor'][0]
    $acl = New-Object System.DirectoryServices.ActiveDirectorySecurity
    $acl.SetSecurityDescriptorBinaryForm($bytes)
    return $acl
}

foreach ($t in $targets) {
    "=== $($t.Label)"
    "DN: $($t.Dn)"
    $before = Read-Sd $t.Dn
    "sddl before : $($before.GetSecurityDescriptorSddlForm('All'))"
    "owner before: $($before.GetSecurityDescriptorSddlForm('Owner'))"
    $sddl = $before.GetSecurityDescriptorSddlForm('All')
    $idx = $sddl.IndexOf('S:')
    if ($idx -lt 0) { $head = $sddl; $flags = 'AI'; $aces = @() }
    else {
        $head = $sddl.Substring(0, $idx)
        $flags = if ($sddl.Substring($idx) -match '^S:([A-Z]*)') { $Matches[1] } else { 'AI' }
        $aces = @([regex]::Matches($sddl.Substring($idx), '\([^)]*\)') | ForEach-Object { $_.Value })
    }
    $kept = @($aces | Where-Object { $_ -notmatch ';;;WD\)$' })
    $target = $head + 'S:' + $flags + ($kept -join '') + $ace
    "target      : $target"
    try {
        $sec = New-Object System.DirectoryServices.ActiveDirectorySecurity
        $sec.SetSecurityDescriptorSddlForm($target, 'All')
        $bytes = $sec.GetSecurityDescriptorBinaryForm()
        $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$($t.Dn)")
        [void]$de.RefreshCache([string[]]@('nTSecurityDescriptor'))
        $de.InvokeSet('nTSecurityDescriptor', $bytes)
        $de.CommitChanges()
        'commit returned ok'
    } catch {
        "COMMIT FAILED: $($_.Exception.Message)"
        if ($_.Exception.InnerException) { "  inner: $($_.Exception.InnerException.Message)" }
    }
    $after = Read-Sd $t.Dn
    "sddl after  : $($after.GetSecurityDescriptorSddlForm('All'))"
    "audit after : $(@($after.GetAuditRules($true,$false,[System.Security.Principal.SecurityIdentifier])).Count)"
    ''
}
'RESULT: CA01_SACL_DONE'
