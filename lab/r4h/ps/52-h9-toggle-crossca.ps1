# 52-h9-toggle-crossca.ps1 - Toggle IS_CROSS_CA (0x800) on the R4H-CrossCA template.
# -On: set 0x800 in flags. -Off: clear it.
param([switch]$On, [switch]$Off)
$ErrorActionPreference = 'Stop'
$cfg = (Get-ADRootDSE).configurationNamingContext
$base = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$dn = (Get-ADObject -SearchBase $base -Filter "name -eq 'R4H-CrossCA'" -Properties name).DistinguishedName
$t = Get-ADObject -Identity $dn -Properties flags
$f = [int]$t.flags
"=== before: flags=0x{0:X} ==="  -f $f
if ($On)  { $f = $f -bor 0x800;  Set-ADObject -Identity $dn -Replace @{flags=$f}; "=== set 0x800 ===" }
if ($Off) { $f = $f -band (-bnot 0x800); Set-ADObject -Identity $dn -Replace @{flags=$f}; "=== cleared 0x800 ===" }
$t2 = Get-ADObject -Identity $dn -Properties flags
"=== after: flags=0x{0:X} ==="  -f [int]$t2.flags
"~DONE"
