# r4h3c/ps/dc01-oid-grant2.ps1 - fix the CN=OID delegation (CC, not CA) and
# grant ESC13-Admins the two replication extended rights with .NET ACLs.
# 11/12/2026.
$ErrorActionPreference = 'Continue'
Import-Module ActiveDirectory -ErrorAction Stop
New-Item -ItemType Directory -Force 'C:\lab\export' | Out-Null
$out = 'C:\lab\export\r4h3c-oid-grant2.txt'
$oidDn = 'CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local'
$dom   = 'DC=lab,DC=local'
$L = @()
$L += "=== remove the wrong alice ACE from CN=OID ==="
$L += (dsacls $oidDn /R "LAB\alice" | Out-String)
$L += "=== grant: alice Create Child on CN=OID (this object) ==="
$L += (dsacls $oidDn /I:T /G "LAB\alice:CC" | Out-String)
$L += "=== grant: alice Write Property on CN=OID subtree ==="
$L += (dsacls $oidDn /I:S /G "LAB\alice:WP" | Out-String)
$L += "=== alice ACEs on CN=OID ==="
$L += (dsacls $oidDn | Select-String -Pattern 'alice' -Context 0,12 | Out-String)
$L += "=== grant ESC13-Admins replication rights (.NET) ==="
$sid = (Get-ADGroup -Identity 'ESC13-Admins').SID
$acl = Get-Acl -Path ("AD:" + $dom)
foreach ($g in '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2', '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2') {
    $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        $sid, [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
        [System.Security.AccessControl.AccessControlType]::Allow, [guid]$g)
    $acl.AddAccessRule($ace)
    $L += "added extended right $g for $sid"
}
Set-Acl -Path ("AD:" + $dom) -AclObject $acl
$L += "=== domain ACL: ESC13-Admins extended rights ==="
$check = Get-Acl -Path ("AD:" + $dom)
$L += ($check.Access | Where-Object { $_.IdentityReference -eq 'LAB\ESC13-Admins' -or $_.IdentityReference -eq 'ESC13-Admins' } |
       ForEach-Object { "type=$($_.AccessControlType) rights=$($_.ActiveDirectoryRights) objectType=$($_.ObjectType) inherited=$($_.IsInherited)" }) -join "`n"
$g = Get-ADGroup -Identity 'ESC13-Admins' -Properties Members
$L += "ESC13-Admins_members=" + (($g.Members | ForEach-Object { ($_ -split ',')[0] }) -join ';')
$L | Out-File -FilePath $out -Encoding utf8
$L
