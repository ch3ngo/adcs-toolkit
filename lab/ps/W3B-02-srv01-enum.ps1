<#
W3B-02-srv01-windows-enum.ps1
Wave 3 block 2: the whole-`esc-full` Windows-side enumeration, once, from
SRV01 (a member server) as LAB\alice, so later blocks can quote it instead of
re-running it.

Produces (under C:\lab\export\windows-enum\):
  locksmith-console.txt / locksmith-json.json
  pspkiaudit-objectcontrollers.txt / pspkiaudit-invoke.log
  certify-enum-templates.txt / certify-enum-cas.txt / certify-enum-pkiobjects.txt
  ldap-pki-object-acls.txt
  tool-syntax.txt

Read-only: no template, ACL or CA setting is changed.
#>

param(
    [string]$Mac,
    [string]$UserName = 'LAB\alice',
    [string]$Password = 'P@ssw0rd-alice'
)

$ErrorActionPreference = 'Continue'
$dir = 'C:\lab\export\windows-enum'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$cred = New-Object System.Management.Automation.PSCredential(
    $UserName, (ConvertTo-SecureString $Password -AsPlainText -Force))

function Invoke-AsAlice {
    param([string]$Name, [string]$Body)
    $script = "$dir\_run-$Name.ps1"
    $o = "$dir\$Name.txt"
    $e = "$dir\$Name.err.txt"
    Set-Content -Path $script -Value $Body -Encoding ASCII
    Remove-Item $o, $e -ErrorAction SilentlyContinue
    $p = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
        -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru -Wait `
        -RedirectStandardOutput $o -RedirectStandardError $e `
        -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$script)
    Write-Host ("[{0}] alice exit={1} out={2} bytes err={3} bytes" -f $Name, $p.ExitCode,
        (Get-Item $o -ErrorAction SilentlyContinue).Length, (Get-Item $e -ErrorAction SilentlyContinue).Length)
}

# ------------------------------------------------------------ syntax dump ---
$syntax = @"
Import-Module C:\tools\Locksmith\Locksmith-main\Locksmith.psd1
'=== Locksmith version ==='
(Get-Module Locksmith).Version
'=== Invoke-Locksmith parameter sets ==='
(Get-Command Invoke-Locksmith).ParameterSets | ForEach-Object { `$_.ToString() }
'=== parameters ==='
(Get-Command Invoke-Locksmith).Parameters.Keys -join ', '
Import-Module C:\tools\PSPKIAudit\PSPKIAudit-main\PSPKIAudit.psd1
'=== Invoke-PKIAudit parameter sets ==='
(Get-Command Invoke-PKIAudit).ParameterSets | ForEach-Object { `$_.ToString() }
'=== Get-AuditPKIADObjectControllers parameters ==='
(Get-Command Get-AuditPKIADObjectControllers).Parameters.Keys -join ', '
"@
Set-Content -Path "$dir\tool-syntax.txt" -Value (& {
    $c = New-Object System.Management.Automation.PSCredential($UserName, (ConvertTo-SecureString $Password -AsPlainText -Force))
    $s = "$dir\_syntax.ps1"; Set-Content -Path $s -Value $syntax -Encoding ASCII
    $o = "$dir\tool-syntax.txt.raw"
    Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
        -Credential $c -WindowStyle Hidden -PassThru -Wait -RedirectStandardOutput $o `
        -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$s) | Out-Null
    Get-Content $o -Raw
}) -Encoding UTF8

# --------------------------------------------------------------- Certify ---
Invoke-AsAlice -Name 'certify-enum-templates' -Body @'
Import-Module C:\lab\w3b-enum-templates.ps1 -ErrorAction SilentlyContinue
$ErrorActionPreference = 'Continue'
"whoami: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"
'--- enum-templates (all) ---'
& C:\tools\Certify.exe enum-templates
"exit=$LASTEXITCODE"
'@

Invoke-AsAlice -Name 'certify-enum-vuln' -Body @'
$ErrorActionPreference = 'Continue'
'--- enum-templates --filter-enabled --filter-vulnerable --hide-admins ---'
& C:\tools\Certify.exe enum-templates --filter-enabled --filter-vulnerable --hide-admins
"exit=$LASTEXITCODE"
'@

Invoke-AsAlice -Name 'certify-enum-cas' -Body @'
$ErrorActionPreference = 'Continue'
'--- enum-cas ---'
& C:\tools\Certify.exe enum-cas
"exit=$LASTEXITCODE"
'@

Invoke-AsAlice -Name 'certify-enum-pkiobjects' -Body @'
$ErrorActionPreference = 'Continue'
'--- enum-pkiobjects ---'
& C:\tools\Certify.exe enum-pkiobjects
"exit=$LASTEXITCODE"
'@

# ------------------------------------------------------------- Locksmith ---
Invoke-AsAlice -Name 'locksmith-console' -Body @'
$ErrorActionPreference = 'Continue'
Import-Module C:\tools\Locksmith\Locksmith-main\Locksmith.psd1
"whoami: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"
try {
    Invoke-Locksmith -Mode 0 -ErrorAction Stop | Out-String -Width 200
} catch {
    "MODE0 FAILED: $($_.Exception.Message)"
    try { Invoke-Locksmith -Mode 1 | Out-String -Width 200 } catch { "MODE1 FAILED: $($_.Exception.Message)" }
}
'@

Invoke-AsAlice -Name 'locksmith-json' -Body @'
$ErrorActionPreference = 'Continue'
Import-Module C:\tools\Locksmith\Locksmith-main\Locksmith.psd1
$out = "C:\lab\export\windows-enum\locksmith.json"
try {
    Invoke-Locksmith -Mode 0 -OutputPath $out -Format JSON -ErrorAction Stop | Out-Null
    "wrote $out"
} catch {
    "JSON MODE FAILED: $($_.Exception.Message)"
}
if (Test-Path $out) { "size=$((Get-Item $out).Length)" }
'@

# ------------------------------------------------------------ PSPKIAudit ---
Invoke-AsAlice -Name 'pspkiaudit-objectcontrollers' -Body @'
$ErrorActionPreference = 'Continue'
Import-Module C:\tools\PSPKIAudit\PSPKIAudit-main\PSPKIAudit.psd1
"whoami: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"
'--- Get-AuditPKIADObjectControllers | Format-PKIADObjectControllers ---'
try {
    $c = Get-AuditPKIADObjectControllers -ErrorAction Stop
    Format-PKIADObjectControllers $c | Out-String -Width 250
} catch {
    "FAILED: $($_.Exception.Message)"
}
'@

Invoke-AsAlice -Name 'pspkiaudit-invoke' -Body @'
$ErrorActionPreference = 'Continue'
Import-Module C:\tools\PSPKIAudit\PSPKIAudit-main\PSPKIAudit.psd1
$out = 'C:\lab\export\windows-enum\pspkiaudit'
New-Item -ItemType Directory -Force -Path $out | Out-Null
try {
    Invoke-PKIAudit -OutputPath $out -ErrorAction Continue | Out-String -Width 200
} catch {
    "INVOKE FAILED: $($_.Exception.Message)"
}
Get-ChildItem $out -Recurse | ForEach-Object { "wrote $($_.FullName) ($($_.Length) bytes)" }
'@

# ------------------------------------------------- raw LDAP ACL dump (AD) ---
Invoke-AsAlice -Name 'ldap-pki-object-acls' -Body @'
$ErrorActionPreference = 'Continue'
Import-Module ActiveDirectory
$cfg = (Get-ADRootDSE).configurationNamingContext
function Show-Acl([string]$dn) {
    "================================================================"
    "OBJECT: $dn"
    try {
        $o = Get-ADObject -Identity $dn -Properties nTSecurityDescriptor -ErrorAction Stop
        $sd = [System.Security.AccessControl.DirectorySecurity]$o.nTSecurityDescriptor
        "owner: $($sd.GetOwner([System.Security.Principal.SecurityIdentifier]).Value)"
        "sddl : $($sd.Sddl)"
        $sd.Access | ForEach-Object {
            "  {0,-6} {1,-45} rights=0x{2:X8} objType={3} inhObjType={4} inherited={5}" -f `
                $_.AccessControlType, $_.IdentityReference, [int]$_.ActiveDirectoryRights, `
                $_.ObjectType, $_.InheritedObjectType, $_.IsInherited
        }
    } catch { "  FAILED: $($_.Exception.Message)" }
}
Show-Acl "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$cfg"
Show-Acl "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"
Show-Acl "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
Show-Acl "CN=CA01,CN=Computers,DC=lab,DC=local"
Show-Acl "CN=LAB-CA01-CA,CN=Certification Authorities,CN=Public Key Services,CN=Services,$cfg"
"================================================================"
'--- schemaIDGUIDs used by the ESC5 grants ---'
foreach ($a in 'cACertificate','certificateTemplates') {
    $s = Get-ADObject -SearchBase (Get-ADRootDSE).schemaNamingContext -LDAPFilter "(lDAPDisplayName=$a)" -Properties schemaIDGUID
    "{0}: {1}" -f $a, $s.schemaIDGUID
}
'--- pKICertificateTemplate class GUID ---'
(Get-ADObject -SearchBase (Get-ADRootDSE).schemaNamingContext -LDAPFilter "(lDAPDisplayName=pKICertificateTemplate)" -Properties schemaIDGUID).schemaIDGUID
'@

Write-Host 'RESULT: WINDOWS_ENUM_DONE'
