<#
W3B-10e-sacl-sddl.ps1 - find a SACL write that actually persists.

Finding from W3B-10d: a descriptor read without a SACL produces an
ActiveDirectorySecurity whose SACL presence flag is false, so AddAuditRule
updates the in-memory system ACL but the committed descriptor still omits the
SACL. Fix under test: round-trip through SDDL with an explicit S: section so
the presence flag is set, then commit.
#>
param([string]$Mac)
$ErrorActionPreference = 'Continue'
$cfg = (Get-ADRootDSE).configurationNamingContext
$dn = "CN=ESC4-Writable,CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"

$sig = @'
using System;
using System.Runtime.InteropServices;
public class W3bPriv2 {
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
    return err;
  }
}
'@
try { Add-Type -TypeDefinition $sig -ErrorAction Stop } catch {}
"SeSecurityPrivilege (0=ok): $([W3bPriv2]::Enable('SeSecurityPrivilege'))"

function Read-Sd([string]$dn) {
    $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    $s = New-Object System.DirectoryServices.DirectorySearcher($de)
    $s.SearchScope = 'Base'; $s.PageSize = 1
    $s.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl -bor
                       [System.DirectoryServices.SecurityMasks]::Sacl -bor
                       [System.DirectoryServices.SecurityMasks]::Owner
    $r = $s.FindOne()
    $bytes = [byte[]]$r.Properties['ntsecuritydescriptor'][0]
    $acl = New-Object System.DirectoryServices.ActiveDirectorySecurity
    $acl.SetSecurityDescriptorBinaryForm($bytes)
    return @{ Entry = $de; Acl = $acl }
}
function Audit-Count([string]$dn) {
    $h = Read-Sd $dn
    return @($h.Acl.GetAuditRules($true, $false, [System.Security.Principal.SecurityIdentifier])).Count
}

$everyone = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
$rights = [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty -bor
          [System.DirectoryServices.ActiveDirectoryRights]::WriteDac -bor
          [System.DirectoryServices.ActiveDirectoryRights]::WriteOwner -bor
          [System.DirectoryServices.ActiveDirectoryRights]::Delete -bor
          [System.DirectoryServices.ActiveDirectoryRights]::CreateChild
$flags = [System.Security.AccessControl.AuditFlags]::Success -bor [System.Security.AccessControl.AuditFlags]::Failure

$h = Read-Sd $dn
$sddl = $h.Acl.GetSecurityDescriptorSddlForm('All')
"sddl now: $sddl"
"audit count now: $($h.Acl.GetAuditRules($true,$false,[System.Security.Principal.SecurityIdentifier]).Count)"

# Build the SDDL the audit ACE represents, then merge it into the full SDDL.
$rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule($everyone, $rights, $flags,
    [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None)
$aceSddl = $rule.GetSddlForm('All')
"ace sddl: $aceSddl"

$withSacl = [regex]::Replace($sddl, '^(O:[^D]*D:.*?)(S:.*)?$', {
    param($m)
    $left = $m.Groups[1].Value
    if ($m.Groups[2].Success -and $m.Groups[2].Value) {
        return $left + $m.Groups[2].Value + $aceSddl
    }
    return $left + 'S:' + $aceSddl
}.GetNewClosure())
"target sddl: $withSacl"

'--- attempt A: SetSecurityDescriptorSddlForm(All) on a fresh object, then ObjectSecurity setter ---'
try {
    $new = New-Object System.DirectoryServices.ActiveDirectorySecurity
    $new.SetSecurityDescriptorSddlForm($withSacl, 'All')
    "in-memory audit count: $(@($new.GetAuditRules($true,$false,[System.Security.Principal.SecurityIdentifier])).Count)"
    $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    $de.psbase.ObjectSecurity = $new
    $de.psbase.CommitChanges()
    'commit ok'
} catch { "FAILED: $($_.Exception.Message)" }
"audit after A: $(Audit-Count $dn)"
"sddl after A : $((Read-Sd $dn).Acl.GetSecurityDescriptorSddlForm('All'))"

'--- attempt B: set ObjectSecurity to the binary form of the merged descriptor ---'
try {
    $bin = (New-Object System.DirectoryServices.ActiveDirectorySecurity)
    $bin.SetSecurityDescriptorSddlForm($withSacl, 'All')
    $bytes = $bin.GetSecurityDescriptorBinaryForm()
    $de2 = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    $acl2 = $de2.psbase.ObjectSecurity
    $acl2.SetSecurityDescriptorBinaryForm($bytes)
    $de2.psbase.ObjectSecurity = $acl2
    $de2.psbase.CommitChanges()
    'commit ok'
} catch { "FAILED: $($_.Exception.Message)" }
"audit after B: $(Audit-Count $dn)"

# cleanup for repeatability: strip the Everyone audit ACE again
try {
    $h3 = Read-Sd $dn
    $sddl3 = $h3.Acl.GetSecurityDescriptorSddlForm('All')
    $stripped = [regex]::Replace($sddl3, 'S:.*$', '')
    $clean = New-Object System.DirectoryServices.ActiveDirectorySecurity
    $clean.SetSecurityDescriptorSddlForm($stripped, 'All')
    $de3 = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    $de3.psbase.ObjectSecurity = $clean
    $de3.psbase.CommitChanges()
} catch { "cleanup failed: $($_.Exception.Message)" }
"audit after cleanup: $(Audit-Count $dn)"
'RESULT: SACL_SDDL_DONE'
