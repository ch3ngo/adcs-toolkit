# W3B9-h1-set-template.ps1 - H1 variant matrix: set flags / pKIKeyUsage / depth
# on one template and print the resulting attribute values.
#   -Template H1-Flags80 -Flags 0x80 -KeyUsage 86 -Depth -1
# Any value left empty is not touched. -Restore restores the block-9 baseline
# values for H1-Flags80 (0x80 / A0 00 / 0) and ESC1-SAN (0x10241 / A0 00 / 0).
param(
    [string]$Template = 'H1-Flags80',
    [string]$Flags = '',
    [string]$KeyUsage = '',
    [string]$Depth = '',
    [switch]$ClearEku,
    [switch]$Restore
)
$ErrorActionPreference = 'Stop'
$cfg = (Get-ADRootDSE).configurationNamingContext
$base = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$dn = (Get-ADObject -SearchBase $base -Filter "name -eq '$Template'" -Properties name).DistinguishedName

$baseline = @{
    'H1-Flags80' = @{ flags = 0x80;    ku = 'A0 00'; depth = 0 }
    'ESC1-SAN'   = @{ flags = 0x10241; ku = 'A0 00'; depth = 0 }
}
if ($Restore) {
    $b = $baseline[$Template]
    $Flags = ('0x{0:X}' -f $b.flags); $KeyUsage = $b.ku; $Depth = "$($b.depth)"
}

"=== before: $Template ($dn) ==="
$t = Get-ADObject -Identity $dn -Properties flags,'pKIKeyUsage','pKIMaxIssuingDepth',revision
"flags=0x{0:X} ku={1} depth={2} revision={3}" -f [int]$t.flags, (($t.pKIKeyUsage | % { '{0:X2}' -f $_ }) -join ' '), $t.pKIMaxIssuingDepth, $t.revision

$set = @{}
if ($Flags)    { $set['flags'] = [int]$Flags }
if ($KeyUsage) { $set['pKIKeyUsage'] = [byte[]]($KeyUsage -split '\s+' | % { [Convert]::ToByte($_, 16) }) }
if ($Depth -ne '') { $set['pKIMaxIssuingDepth'] = [int]$Depth }
if ($ClearEku) {
    Set-ADObject -Identity $dn -Clear 'pKIExtendedKeyUsage','msPKI-Certificate-Application-Policy'
    "=== cleared EKU attributes ==="
}
if ($set.Count -gt 0) {
    Set-ADObject -Identity $dn -Replace $set
    "=== wrote: $($set.Keys -join ', ') ==="
}
$t = Get-ADObject -Identity $dn -Properties flags,'pKIKeyUsage','pKIMaxIssuingDepth',revision
"=== after ==="
"flags=0x{0:X} ku={1} depth={2} revision={3}" -f [int]$t.flags, (($t.pKIKeyUsage | % { '{0:X2}' -f $_ }) -join ' '), $t.pKIMaxIssuingDepth, $t.revision
