<#
W3B-10d-sacl-debug.ps1 - why does the audit ACE not persist?

Reports: whether SeSecurityPrivilege is really held (AdjustTokenPrivileges sets
ERROR_NOT_ALL_ASSIGNED rather than returning false), whether the descriptor
read returns a SACL at all, and whether the commit keeps it via the
ObjectSecurity setter or only via the ntSecurityDescriptor property.
#>
param([string]$Mac)
$ErrorActionPreference = 'Continue'
$cfg = (Get-ADRootDSE).configurationNamingContext
$dn = "CN=ESC4-Writable,CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"

$sig = @'
using System;
using System.Runtime.InteropServices;
public class W3bPrivDbg {
  [DllImport("advapi32.dll", SetLastError=true)]
  public static extern bool OpenProcessToken(IntPtr h, uint acc, out IntPtr phtok);
  [DllImport("advapi32.dll", SetLastError=true)]
  public static extern bool LookupPrivilegeValue(string host, string name, ref long pluid);
  [DllImport("advapi32.dll", SetLastError=true)]
  public static extern bool AdjustTokenPrivileges(IntPtr htok, bool disall, ref TokPriv1Luid newst, int len, IntPtr prev, IntPtr relen);
  [DllImport("kernel32.dll")]
  public static extern IntPtr GetCurrentProcess();
  [StructLayout(LayoutKind.Sequential, Pack=1)]
  public struct TokPriv1Luid { public int Count; public long Luid; public int Attr; }
  public static int Enable(string priv) {
    TokPriv1Luid tp; tp.Count = 1; tp.Luid = 0; tp.Attr = 2;
    IntPtr htok;
    if (!OpenProcessToken(GetCurrentProcess(), 0x28, out htok)) return -1;
    if (!LookupPrivilegeValue(null, priv, ref tp.Luid)) return -2;
    bool ok = AdjustTokenPrivileges(htok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
    int err = Marshal.GetLastWin32Error();
    if (!ok) return -3;
    return err;   // 0 = assigned, 1300 = ERROR_NOT_ALL_ASSIGNED
  }
}
'@
try { Add-Type -TypeDefinition $sig -ErrorAction Stop } catch { "add-type: $($_.Exception.Message)" }
"enable result (0=ok, 1300=not assigned): $([W3bPrivDbg]::Enable('SeSecurityPrivilege'))"

function Read-Sd([string]$dn) {
    $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    $s = New-Object System.DirectoryServices.DirectorySearcher($de)
    $s.SearchScope = 'Base'; $s.PageSize = 1
    $s.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl -bor
                       [System.DirectoryServices.SecurityMasks]::Sacl -bor
                       [System.DirectoryServices.SecurityMasks]::Owner
    $r = $s.FindOne()
    if (-not $r) { throw "no read" }
    $bytes = [byte[]]$r.Properties['ntsecuritydescriptor'][0]
    $acl = New-Object System.DirectoryServices.ActiveDirectorySecurity
    $acl.SetSecurityDescriptorBinaryForm($bytes)
    return @{ Entry = $de; Acl = $acl; Bytes = $bytes }
}

$h = Read-Sd $dn
"sddl before (all) : $($h.Acl.GetSecurityDescriptorSddlForm('All'))"
"has S: section    : $($h.Acl.GetSecurityDescriptorSddlForm('All') -match 'S:')"
"audit rules before: $(@($h.Acl.GetAuditRules($true,$false,[System.Security.Principal.SecurityIdentifier])).Count)"

$everyone = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
$rights = [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty
$flags = [System.Security.AccessControl.AuditFlags]::Success -bor [System.Security.AccessControl.AuditFlags]::Failure
$rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule($everyone, $rights, $flags,
    [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None)
try { [void]$h.Acl.AddAuditRule($rule); "AddAuditRule: ok" } catch { "AddAuditRule FAILED: $($_.Exception.Message)" }
"sddl in memory    : $($h.Acl.GetSecurityDescriptorSddlForm('All'))"

'--- attempt 1: ObjectSecurity setter + CommitChanges ---'
try {
    $h.Entry.psbase.ObjectSecurity = $h.Acl
    $h.Entry.psbase.CommitChanges()
    'commit ok'
} catch { "commit FAILED: $($_.Exception.Message)" }
$c1 = Read-Sd $dn
"audit after t1    : $(@($c1.Acl.GetAuditRules($true,$false,[System.Security.Principal.SecurityIdentifier])).Count)"

'--- attempt 2: ntsecuritydescriptor property + CommitChanges on a fresh entry ---'
try {
    $de2 = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    $de2.Properties['ntsecuritydescriptor'].Value = $h.Acl
    $de2.CommitChanges()
    'commit ok'
} catch { "commit FAILED: $($_.Exception.Message)" }
$c2 = Read-Sd $dn
"audit after t2    : $(@($c2.Acl.GetAuditRules($true,$false,[System.Security.Principal.SecurityIdentifier])).Count)"
"sddl after t2     : $($c2.Acl.GetSecurityDescriptorSddlForm('All'))"

'--- attempt 3: dsacls /S ---'
$res = & dsacls $dn /S /A "Everyone:WP" 2>&1
"dsacls exit: $LASTEXITCODE"
$res | ForEach-Object { "  dsacls> $_" }
$c3 = Read-Sd $dn
"audit after t3    : $(@($c3.Acl.GetAuditRules($true,$false,[System.Security.Principal.SecurityIdentifier])).Count)"
"sddl after t3     : $($c3.Acl.GetSecurityDescriptorSddlForm('All'))"

'RESULT: SACL_DEBUG_DONE'
