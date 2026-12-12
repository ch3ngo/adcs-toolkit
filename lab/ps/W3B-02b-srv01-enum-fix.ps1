<#
W3B-02b-srv01-enum-fix.ps1
Wave 3 block 2: second pass over the enumeration pieces that failed in
W3B-02 (PSPKIAudit manifest needs the missing PSPKI module, Locksmith
-OutputPath wants a directory, and the ACL dump needs the
ActiveDirectorySecurity type, not DirectorySecurity).

Produces, as alice, under C:\lab\export\windows-enum\:
  locksmith-mode1.txt, locksmith/locksmith*.json
  pspkiaudit-objectcontrollers.txt, pspkiaudit-invoke.txt
  ldap-pki-object-acls.txt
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

# ------------------------------------------------- Locksmith: mode 1 + JSON ---
New-Item -ItemType Directory -Force -Path "$dir\locksmith" | Out-Null
Invoke-AsAlice -Name 'locksmith-mode1' -Body @'
$ErrorActionPreference = 'Continue'
Import-Module C:\tools\Locksmith\Locksmith-main\Locksmith.psd1 -Force
"whoami: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"
"module version: $((Get-Module Locksmith).Version)"
'--- Invoke-Locksmith -Mode 1 ---'
try {
    Invoke-Locksmith -Mode 1 -ErrorAction Stop | Out-String -Width 220
} catch {
    "MODE1 FAILED: $($_.Exception.Message)"
    $_.ScriptStackTrace
}
'@

Invoke-AsAlice -Name 'locksmith-json' -Body @'
$ErrorActionPreference = 'Continue'
Import-Module C:\tools\Locksmith\Locksmith-main\Locksmith.psd1 -Force
$out = 'C:\lab\export\windows-enum\locksmith'
try {
    Invoke-Locksmith -Mode 1 -OutputPath $out -Format JSON -ErrorAction Stop | Out-Null
    'json written'
} catch {
    "JSON FAILED: $($_.Exception.Message)"
}
Get-ChildItem $out | ForEach-Object { "file: $($_.Name) ($($_.Length) bytes)" }
'@

# ------------------------------------------------ PSPKIAudit without PSPKI ---
Invoke-AsAlice -Name 'pspkiaudit-objectcontrollers' -Body @'
$ErrorActionPreference = 'Continue'
# The module manifest lists PSPKI as a required module and PSPKI is not on this
# offline host, so load the implementation script directly. Only the
# AD-ACL functions are used; they do not call PSPKI.
. C:\tools\PSPKIAudit\PSPKIAudit-main\Code\Invoke-PKIAudit.ps1
"whoami: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"
'--- Get-AuditPKIADObjectControllers | Format-PKIAdObjectControllers ---'
try {
    $c = Get-AuditPKIADObjectControllers -ErrorAction Stop
    Format-PKIAdObjectControllers $c | Out-String -Width 250
} catch {
    "FAILED: $($_.Exception.Message)"
    $_.ScriptStackTrace
}
'@

Invoke-AsAlice -Name 'pspkiaudit-invoke' -Body @'
$ErrorActionPreference = 'Continue'
. C:\tools\PSPKIAudit\PSPKIAudit-main\Code\Invoke-PKIAudit.ps1
$out = 'C:\lab\export\windows-enum\pspkiaudit'
New-Item -ItemType Directory -Force -Path $out | Out-Null
try {
    Invoke-PKIAudit -OutputPath $out -ErrorAction Continue | Out-String -Width 200
} catch {
    "INVOKE FAILED: $($_.Exception.Message)"
}
Get-ChildItem $out -Recurse -File | ForEach-Object { "wrote $($_.FullName) ($($_.Length) bytes)" }
'@

# ------------------------------------------- raw LDAP ACL dump, fixed types ---
Invoke-AsAlice -Name 'ldap-pki-object-acls' -Body @'
$ErrorActionPreference = 'Continue'
Import-Module ActiveDirectory
$cfg = (Get-ADRootDSE).configurationNamingContext
function Convert-GuidBytes($b) {
    if ($null -eq $b) { return '<none>' }
    if ($b -is [guid]) { return $b.ToString() }
    if ($b -is [string]) { return $b }
    return ([guid][byte[]]$b).ToString()
}
function Show-Acl([string]$dn) {
    "================================================================"
    "OBJECT: $dn"
    try {
        $o = Get-ADObject -Identity $dn -Properties nTSecurityDescriptor -ErrorAction Stop
        $sd = $o.nTSecurityDescriptor
        "type : $($sd.GetType().FullName)"
        "owner: $($sd.GetOwner([System.Security.Principal.SecurityIdentifier]).Value)"
        "group: $($sd.GetGroup([System.Security.Principal.SecurityIdentifier]).Value)"
        "sddl : $($sd.Sddl)"
        $sd.Access | ForEach-Object {
            "  {0,-5} {1,-40} rights=0x{2:X8} obj={3} inhObj={4} inherited={5}" -f `
                $_.AccessControlType, $_.IdentityReference, [int]$_.ActiveDirectoryRights, `
                (Convert-GuidBytes $_.ObjectType), (Convert-GuidBytes $_.InheritedObjectType), $_.IsInherited
        }
    } catch { "  FAILED: $($_.Exception.Message)" }
}
Show-Acl "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$cfg"
Show-Acl "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"
Show-Acl "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
Show-Acl "CN=CA01,CN=Computers,DC=lab,DC=local"
Show-Acl "CN=LAB-CA01-CA,CN=Certification Authorities,CN=Public Key Services,CN=Services,$cfg"
Show-Acl "CN=ESC4-Writable,CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
"================================================================"
'--- schemaIDGUIDs and class GUIDs ---'
foreach ($a in 'cACertificate','certificateTemplates','msPKI-Certificate-Name-Flag','nTSecurityDescriptor','altSecurityIdentities') {
    $s = Get-ADObject -SearchBase (Get-ADRootDSE).schemaNamingContext -LDAPFilter "(lDAPDisplayName=$a)" -Properties schemaIDGUID
    "{0}: {1}" -f $a, (Convert-GuidBytes $s.schemaIDGUID)
}
$c = Get-ADObject -SearchBase (Get-ADRootDSE).schemaNamingContext -LDAPFilter "(lDAPDisplayName=pKICertificateTemplate)" -Properties schemaIDGUID
"class pKICertificateTemplate: $((Convert-GuidBytes $c.schemaIDGUID))"
'@

Write-Host 'RESULT: WINDOWS_ENUM_FIX_DONE'
