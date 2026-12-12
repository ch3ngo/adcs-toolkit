<#
W3B-18b-dc01-dsacls-baseline.ps1 - is dsacls /G broken for plain grants too?

Q10 said dsacls cannot create object-specific ACEs. The isolated test showed it
creates no ACE at all, not even `DS\user:WP` (no object type). This checks a
plain generic grant on an ordinary domain object, then removes it.
#>
param([string]$Mac, [string]$OutDir = 'C:\lab\export\esc5')
$ErrorActionPreference = 'Continue'
$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s); Write-Host $s }
$bob = 'CN=Bob,CN=Users,DC=lab,DC=local'

function Show-Alice([string]$dn, [string]$who) {
    $sd = (Get-ADObject -Identity $dn -Properties nTSecurityDescriptor).nTSecurityDescriptor
    $sid = (New-Object System.Security.Principal.NTAccount($who)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    $aces = @($sd.Access | Where-Object { $_.IdentityReference.Value -eq $sid -and -not $_.IsInherited })
    L ("  {0} own ACEs: {1}" -f $who, $aces.Count)
    foreach ($a in $aces) { L ("    rights=0x{0:X8} obj={1}" -f [int]$a.ActiveDirectoryRights, $a.ObjectType) }
}

L "=== dsacls plain grant test on $env:COMPUTERNAME at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ==="
L "dn: $bob"
Show-Alice $bob 'LAB\alice'

foreach ($grant in @('LAB\alice:WP', 'LAB\alice:GA', 'LAB\alice:F')) {
    L ''
    L "CASE: dsacls /G `"$grant`""
    $r = & dsacls $bob /G $grant 2>&1
    L ("  exit: {0}" -f $LASTEXITCODE)
    $r | Select-Object -First 3 | ForEach-Object { L ("  > $_") }
    Show-Alice $bob 'LAB\alice'
    [void](& dsacls $bob /R 'LAB\alice' 2>&1)
    L ("  after /R: {0}" -f (@((Get-ADObject -Identity $bob -Properties nTSecurityDescriptor).nTSecurityDescriptor.Access |
        Where-Object { $_.IdentityReference -match 'alice' -and -not $_.IsInherited }).Count))
}

# control: the same grant through ADSI, to show the object and the token accept it
L ''
L 'CONTROL: ADSI grant WriteProperty on description for LAB\alice'
$entry = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$bob")
$acl = $entry.psbase.ObjectSecurity
$sid = (New-Object System.Security.Principal.NTAccount('LAB\alice')).Translate([System.Security.Principal.SecurityIdentifier])
$ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid,
    [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty,
    [System.Security.AccessControl.AccessControlType]::Allow,
    [guid]'bf967950-0de6-11d0-a285-00aa003049e2')
$acl.AddAccessRule($ace)
$entry.psbase.ObjectSecurity = $acl
$entry.CommitChanges()
Show-Alice $bob 'LAB\alice'
[void](& dsacls $bob /R 'LAB\alice' 2>&1)
L ("after /R (dsacls): {0}" -f (@((Get-ADObject -Identity $bob -Properties nTSecurityDescriptor).nTSecurityDescriptor.Access |
    Where-Object { $_.IdentityReference -match 'alice' -and -not $_.IsInherited }).Count))

$out | Set-Content -Path "$OutDir\q10-dsacls-plain.txt" -Encoding UTF8
Write-Host 'RESULT: DSACLS_PLAIN_DONE'
