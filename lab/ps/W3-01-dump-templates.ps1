<#
W3-01-dump-templates.ps1
Wave 3: dump the exact attribute state and DACL of the templates under test.

Read-only. Writes C:\lab\export\W3-templates.txt and pulls the interesting
fields into one table so config.txt for each ESC can quote verified values
instead of the build script's intent.

Run on DC01 as Administrator (local Administrator == domain Administrator).
#>

param(
    [string]$Mac,
    [string[]]$Templates = @(
        'ESC1-SAN', 'ESC2-AnyPurpose', 'ESC3-Agent', 'ESC3-Target',
        'User', 'ESC15-V1ESS'
    ),
    [string]$OutFile = 'C:\lab\export\W3-templates.txt'
)

$ErrorActionPreference = 'Stop'
$cfg = (Get-ADRootDSE).configurationNamingContext
$tplBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s) }

$props = @(
    'cn', 'displayName', 'revision', 'flags',
    'msPKI-Template-Schema-Version', 'msPKI-Template-Minor-Revision',
    'msPKI-Cert-Template-OID',
    'msPKI-Certificate-Name-Flag', 'msPKI-Enrollment-Flag', 'msPKI-RA-Signature',
    'msPKI-Certificate-Application-Policy', 'msPKI-RA-Application-Policies',
    'msPKI-Certificate-Policy',
    'pKIExtendedKeyUsage', 'pKICriticalExtensions', 'pKIDefaultKeySpec',
    'pKIKeyUsage', 'pKIMaxIssuingDepth', 'pKIExpirationPeriod', 'pKIOverlapPeriod',
    'pKIDefaultCSPs',
    'whenCreated', 'whenChanged', 'uSNChanged'
)

L "=== Wave 3 template dump on $env:COMPUTERNAME at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ==="
L "config NC: $cfg"
L ""

foreach ($name in $Templates) {
    $dn = "CN=$name,$tplBase"
    L "----------------------------------------------------------------"
    L "TEMPLATE: $name"
    L "DN: $dn"
    try {
        $o = Get-ADObject -Identity $dn -Properties $props -ErrorAction Stop
    } catch {
        L "  NOT PRESENT: $($_.Exception.Message)"
        L ""
        continue
    }
    foreach ($p in $props) {
        $v = $o.$p
        if ($null -eq $v) { $v = '<absent>' }
        elseif ($v -isnot [string] -and $v -is [System.Collections.IEnumerable]) {
            $v = (($v | ForEach-Object { "$_" }) -join ', ')
        }
        L ("  {0,-38} = {1}" -f $p, $v)
    }
    # flags in hex too, because the decimal values are unreadable
    L ("  {0,-38} = 0x{1:X}" -f 'flags(hex)', [int64]$o.flags)
    if ($o.'msPKI-Certificate-Name-Flag' -ne $null) {
        L ("  {0,-38} = 0x{1:X}" -f 'msPKI-Certificate-Name-Flag(hex)', [int64]$o.'msPKI-Certificate-Name-Flag')
    }
    if ($o.'msPKI-Enrollment-Flag' -ne $null) {
        L ("  {0,-38} = 0x{1:X}" -f 'msPKI-Enrollment-Flag(hex)', [int64]$o.'msPKI-Enrollment-Flag')
    }

    # DACL, expanded
    L "  --- DACL (allow ACEs, resolved) ---"
    $t = [ADSI]"LDAP://$dn"
    $RIGHT_ENROLL = [GUID]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
    $RIGHT_AUTOENROLL = [GUID]'a05b8cc2-17bc-4802-a710-e7c15ab866a2'
    foreach ($ace in $t.ObjectSecurity.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])) {
        if ($ace.AccessControlType -ne 'Allow') { continue }
        try { $who = $ace.IdentityReference.Translate([System.Security.Principal.NTAccount]).Value }
        catch { $who = $ace.IdentityReference.Value }
        $extra = ''
        if ($ace -is [System.DirectoryServices.ActiveDirectoryAccessRule]) {
            if ($ace.ObjectType -eq $RIGHT_ENROLL) { $extra = ' objectType=Enroll' }
            elseif ($ace.ObjectType -eq $RIGHT_AUTOENROLL) { $extra = ' objectType=AutoEnroll' }
            elseif ($ace.ObjectType -ne [GUID]::Empty) { $extra = " objectType=$($ace.ObjectType)" }
        }
        L ("    {0} rights=0x{1:X}{2}" -f $who, [int]$ace.ActiveDirectoryRights, $extra)
    }
    L ""
}

# Is each template published on the CA?
L "----------------------------------------------------------------"
L "PUBLISHED TEMPLATES on LAB-CA01-CA (certificateTemplates attribute)"
$svcDn = "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"
$svc = Get-ADObject -Identity $svcDn -Properties certificateTemplates
$pub = @($svc.certificateTemplates)
L ("count = {0}" -f $pub.Count)
$pub | Sort-Object | ForEach-Object { L "  $_" }
L ""
foreach ($name in $Templates) {
    L ("published[{0}] = {1}" -f $name, ($pub -contains $name))
}

$out | Set-Content -Path $OutFile -Encoding UTF8
$out | ForEach-Object { Write-Host $_ }
Write-Host "RESULT: DUMP_DONE file=$OutFile templates=$($Templates.Count)"
