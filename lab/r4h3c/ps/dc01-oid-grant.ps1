# r4h3c/ps/dc01-oid-grant.ps1 - row 54: make alice a CN=OID-only writer
# (create children + write properties in the CN=OID subtree), and grant the
# ESC13-Admins group the two replication rights used as the impact proof.
# 11/12/2026.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force 'C:\lab\export' | Out-Null
$out = 'C:\lab\export\r4h3c-oid-grant.txt'
$oidDn = 'CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local'
$tplDn = 'CN=User,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local'
$dom   = 'DC=lab,DC=local'
$L = @()
$L += "=== CN=OID before ==="
$L += (dsacls $oidDn | Out-String)
$L += "=== grant: alice CreateChild on CN=OID (this object only) ==="
$L += (dsacls $oidDn /I:T /G "LAB\alice:CA" | Out-String)
$L += "=== grant: alice WriteProperty on CN=OID subtree ==="
$L += (dsacls $oidDn /I:S /G "LAB\alice:WP" | Out-String)
$L += "=== CN=OID after ==="
$L += (dsacls $oidDn | Out-String)
$L += "=== CN=User template ACL (alice must have no ACE) ==="
$L += (dsacls $tplDn | Out-String)
$L += "=== grant ESC13-Admins the two replication extended rights ==="
$L += (dsacls $dom /G "LAB\ESC13-Admins:CA;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2" | Out-String)
$L += (dsacls $dom /G "LAB\ESC13-Admins:CA;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2" | Out-String)
$g = [ADSI]"LDAP://CN=ESC13-Admins,CN=Users,DC=lab,DC=local"; $g.GetInfo()
$L += "ESC13-Admins_sid=" + (New-Object System.Security.Principal.SecurityIdentifier($g.Properties['objectSid'].Value, 0)).Value
$L += "ESC13-Admins_members=" + (($g.Properties['member'].Value | ForEach-Object { ($_ -split ',')[0] }) -join ';')
$L | Out-File -FilePath $out -Encoding utf8
$L
