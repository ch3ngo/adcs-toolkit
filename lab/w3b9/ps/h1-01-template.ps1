# h1-01-template.ps1 - read (and optionally write) the H1-relevant attributes of
# one certificate template, printing a canonical dump before and after.
#   -Template H1-Flags80
#   -Template X -Flags 0x800 -KeyUsage '86 00' -Depth -1 -ClearEku
#   -Template X -EkuOid 2.5.29.37.0      (set both EKU attributes to Any Purpose)
#   -List                                 (every template: name, flags, ku, depth)
#   -DumpAll                              (all attributes of -Template, canonical)
#   -Hash                                 (SHA256 of the canonical attribute dump)
param(
    [string]$Template = '',
    [string]$Flags = '',
    [string]$KeyUsage = '',
    [string]$Depth = '',
    [string]$EkuOid = '',
    [switch]$ClearEku,
    [switch]$RestoreBaseline,
    [switch]$List,
    [switch]$DumpAll,
    [switch]$Hash,
    [switch]$NoWrite
)
$ErrorActionPreference = 'Stop'
$cfg = (Get-ADRootDSE).configurationNamingContext
$base = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"

function Ku-Hex($v) { if ($null -eq $v) { '<null>' } else { ($v | ForEach-Object { '{0:X2}' -f $_ }) -join ' ' } }
function Attr-Text($o, $n) {
    $p = $o.$n
    if ($null -eq $p -or $p.Count -eq 0) { '<unset>'; return }
    $vals = @($p)
    if ($vals.Count -eq 1 -and $vals[0] -is [byte[]]) { return (Ku-Hex $vals[0]) }
    ($vals | ForEach-Object { if ($_ -is [byte[]]) { Ku-Hex $_ } else { "$_" } }) -join ';'
}

function Canon($dn) {
    $o = Get-ADObject -Identity $dn -Properties *
    $skip = @('whenchanged','whencreated','usnchanged','usncreated','dscorepropagationdata','instancetype','objectguid','revision',
              'propertycount','propertynames','addedproperties','removedproperties','modifiedproperties',
              'created','deleted','lastknownparent','modified','canonicalname',
              'modifytimestamp','createtimestamp')
    $lines = foreach ($p in ($o.PSObject.Properties | Sort-Object Name)) {
        $n = $p.Name
        if ($skip -contains $n.ToLower()) { continue }
        $v = $p.Value
        if ($null -eq $v) { continue }
        if ($v -is [Microsoft.ActiveDirectory.Management.ADPropertyValueCollection]) { $v = @($v) }
        $vals = @($v)
        if ($vals.Count -eq 0) { continue }
        $rendered = ($vals | ForEach-Object {
            if ($_ -is [byte[]]) { 'HEX:' + (($_ | ForEach-Object { '{0:X2}' -f $_ }) -join '') }
            else { "$_" }
        }) -join '|'
        "$n=$rendered"
    }
    $lines
}

if ($List) {
    "name|flags|ku|depth|schema"
    Get-ADObject -SearchBase $base -LDAPFilter '(objectClass=pKICertificateTemplate)' -Properties flags,'pKIKeyUsage','pKIMaxIssuingDepth','msPKI-Template-Schema-Version' |
        Sort-Object Name | ForEach-Object {
            "name={0}|flags=0x{1:X}|ku={2}|depth={3}|schema={4}" -f $_.Name, [int]$_.flags, (Ku-Hex $_.pKIKeyUsage), $_.pKIMaxIssuingDepth, $_.'msPKI-Template-Schema-Version'
        }
    return
}

if (-not $Template) { throw 'need -Template or -List' }
$dn = (Get-ADObject -SearchBase $base -Filter "name -eq '$Template'" -Properties name).DistinguishedName
if (-not $dn) { throw "template $Template not found" }

"=== before: $Template"
"dn=$dn"
$t = Get-ADObject -Identity $dn -Properties flags,'pKIKeyUsage','pKIMaxIssuingDepth',revision,'pKIExtendedKeyUsage','msPKI-Certificate-Application-Policy','pKICriticalExtensions','msPKI-Certificate-Name-Flag','msPKI-Template-Schema-Version'
"flags=0x{0:X} ku={1} depth={2} revision={3}" -f [int]$t.flags, (Ku-Hex $t.pKIKeyUsage), $t.pKIMaxIssuingDepth, $t.revision
"eku=$(Attr-Text $t 'pKIExtendedKeyUsage')"
"apppolicy=$(Attr-Text $t 'msPKI-Certificate-Application-Policy')"
"critical=$(Attr-Text $t 'pKICriticalExtensions')"
"nameflag=0x{0:X} schema={1}" -f [int]$t.'msPKI-Certificate-Name-Flag', $t.'msPKI-Template-Schema-Version'

if (-not $NoWrite -and ($Flags -or $KeyUsage -or $Depth -ne '' -or $ClearEku -or $EkuOid -or $RestoreBaseline)) {
    $set = @{}
    if ($RestoreBaseline) {
        $set['flags'] = [int]0x1023A
        $set['pKIKeyUsage'] = [byte[]](0xA0,0x00)
        $set['pKIMaxIssuingDepth'] = [int]0
        $set['pKIExtendedKeyUsage'] = @('1.3.6.1.5.5.7.3.2','1.3.6.1.5.5.7.3.4','1.3.6.1.4.1.311.10.3.4')
        Set-ADObject -Identity $dn -Clear 'msPKI-Certificate-Application-Policy'
        '=== restored H1-Generic baseline values ==='
    }
    if ($Flags) { $set['flags'] = [int]$Flags }
    if ($KeyUsage) { $set['pKIKeyUsage'] = [byte[]]($KeyUsage -split '\s+' | ForEach-Object { [Convert]::ToByte($_,16) }) }
    if ($Depth -ne '') { $set['pKIMaxIssuingDepth'] = [int]$Depth }
    if ($EkuOid) { $set['pKIExtendedKeyUsage'] = @($EkuOid); $set['msPKI-Certificate-Application-Policy'] = @($EkuOid) }
    if ($ClearEku) { Set-ADObject -Identity $dn -Clear 'pKIExtendedKeyUsage','msPKI-Certificate-Application-Policy'; '=== cleared EKU attrs ===' }
    if ($set.Count -gt 0) { Set-ADObject -Identity $dn -Replace $set; "=== wrote: $($set.Keys -join ',') ===" }
    Start-Sleep -Seconds 1
    $t = Get-ADObject -Identity $dn -Properties flags,'pKIKeyUsage','pKIMaxIssuingDepth',revision,'pKIExtendedKeyUsage','msPKI-Certificate-Application-Policy','pKICriticalExtensions'
    "=== after ==="
    "flags=0x{0:X} ku={1} depth={2} revision={3}" -f [int]$t.flags, (Ku-Hex $t.pKIKeyUsage), $t.pKIMaxIssuingDepth, $t.revision
    "eku=$(Attr-Text $t 'pKIExtendedKeyUsage')"
    "apppolicy=$(Attr-Text $t 'msPKI-Certificate-Application-Policy')"
}

if ($DumpAll) {
    "=== canonical dump: $Template ==="
    $c = (Canon $dn) -join "`n"
    $c
    "=== end canonical dump ==="
}
if ($Hash) {
    $c = (Canon $dn) -join "`n"
    $h = [System.Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($c))
    "sha256=" + (($h | ForEach-Object { '{0:x2}' -f $_ }) -join '')
    "attrlines=" + (($c -split "`n").Count)
}
'~DONE'
