<#
W3B-22-baseline-dump.ps1
Wave 3 block 2b: record the baseline this wave rebuilds to, before the
esc-full snapshot is re-taken.

Covers: NTAuth contents and ACEs, the ESC5/ESC14 object ACEs with schema names,
the audit ACEs on the PKI objects, audit policy, template count and the ESC4
template flags, SubCA publication, CA and KDC service state, CA certificate
count.
#>
param([string]$Mac, [string]$OutDir = 'C:\lab\export\esc5')
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Import-Module ActiveDirectory
$cfg = (Get-ADRootDSE).configurationNamingContext
$schema = (Get-ADRootDSE).schemaNamingContext
$pks = "CN=Public Key Services,CN=Services,$cfg"
$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s); Write-Host $s }

L "=== baseline dump on $env:COMPUTERNAME at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ==="
L ("OS build: {0}" -f (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuild)

$schemaMap = @{}
foreach ($o in Get-ADObject -SearchBase $schema -LDAPFilter '(schemaIDGUID=*)' -Properties lDAPDisplayName,schemaIDGUID) {
    $schemaMap[[guid][byte[]]$o.schemaIDGUID] = $o.lDAPDisplayName
}

$na = Get-ADObject -Identity "CN=NTAuthCertificates,$pks" -Properties cACertificate
L ''
L ("NTAuth cACertificate count: {0}" -f @($na.cACertificate).Count)
foreach ($c in @($na.cACertificate)) {
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(,$c)
    L ("  subject={0} notAfter={1}" -f $cert.Subject, $cert.NotAfter.ToString('dd/MM/yyyy'))
}

function Dump-Acls([string]$dn) {
    $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    $searcher = New-Object System.DirectoryServices.DirectorySearcher($de)
    $searcher.SearchScope = 'Base'; $searcher.PageSize = 1
    $searcher.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl -bor
                              [System.DirectoryServices.SecurityMasks]::Sacl -bor
                              [System.DirectoryServices.SecurityMasks]::Owner
    $r = $searcher.FindOne()
    $acl = New-Object System.DirectoryServices.ActiveDirectorySecurity
    $acl.SetSecurityDescriptorBinaryForm([byte[]]$r.Properties['ntsecuritydescriptor'][0])
    L ''
    L ("ACL {0}" -f $dn)
    foreach ($a in $acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])) {
        if ($a.IsInherited) { continue }
        $name = try { $a.IdentityReference.Translate([System.Security.Principal.NTAccount]).Value } catch { $a.IdentityReference.Value }
        if ($name -notmatch 'alice|bob|carol|Everyone') { continue }
        $obj = '<all attributes>'
        if ($a.ObjectType -ne [guid]::Empty) {
            $obj = if ($schemaMap.ContainsKey($a.ObjectType)) { "$($schemaMap[$a.ObjectType]) ($($a.ObjectType))" } else { "UNRESOLVED ($($a.ObjectType))" }
        }
        L ("  {0,-28} {1,-4} rights=0x{2:X8} {3}" -f $name, 'Allow', [int]$a.ActiveDirectoryRights, $obj)
    }
    $audit = @($acl.GetAuditRules($true, $false, [System.Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq 'S-1-1-0' })
    L ("  audit ACEs (Everyone): {0}" -f $audit.Count)
    foreach ($rule in $audit) {
        L ("    audit flags={0} rights=0x{1:X8} inherit={2}" -f $rule.AuditFlags, [int]$rule.ActiveDirectoryRights, $rule.InheritanceFlags)
    }
}

Dump-Acls "CN=NTAuthCertificates,$pks"
Dump-Acls "CN=LAB-CA01-CA,CN=Enrollment Services,$pks"
Dump-Acls "CN=Certificate Templates,$pks"
Dump-Acls 'CN=Bob,CN=Users,DC=lab,DC=local'
Dump-Acls 'CN=CA01,CN=Computers,DC=lab,DC=local'

L ''
L '--- audit policy ---'
(& auditpol /get /subcategory:"Directory Service Changes" 2>&1) | ForEach-Object { L "  $_" }

L ''
L '--- templates ---'
$tpls = @(Get-ADObject -SearchBase "CN=Certificate Templates,$pks" -SearchScope OneLevel -LDAPFilter '(objectClass=pKICertificateTemplate)' -Properties name)
L ("published-capable template objects: {0}" -f $tpls.Count)
$esc4 = Get-ADObject -Identity "CN=ESC4-Writable,CN=Certificate Templates,$pks" -Properties 'msPKI-Certificate-Name-Flag','msPKI-Enrollment-Flag',flags
L ("ESC4-Writable name flag : {0} (0x{1:X8})" -f $esc4.'msPKI-Certificate-Name-Flag', [int]$esc4.'msPKI-Certificate-Name-Flag')
$esc = Get-ADObject -Identity "CN=LAB-CA01-CA,CN=Enrollment Services,$pks" -Properties certificateTemplates
L ("CA certificateTemplates count: {0}; SubCA published: {1}" -f @($esc.certificateTemplates).Count, ($esc.certificateTemplates -contains 'SubCA'))

L ''
L '--- services ---'
foreach ($s in @('NTDS','DNS','KDC','CertSvc')) {
    $svc = Get-Service $s -ErrorAction SilentlyContinue
    if ($svc) { L ("  {0,-8} {1}" -f $s, $svc.Status) } else { L ("  {0,-8} not present" -f $s) }
}

L ''
L ("RESULT: BASELINE_DUMP_DONE")
$out | Set-Content -Path "$OutDir\baseline-dump.txt" -Encoding UTF8
