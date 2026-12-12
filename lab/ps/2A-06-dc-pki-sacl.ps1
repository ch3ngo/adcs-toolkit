<#
2A-06-dc-pki-sacl.ps1
Wave 2A config step (added in wave 3 block 2b): audit ACEs on every PKI object
that matters, so 5136 fires for ESC4/ESC5/ESC13/ESC14 tooling changes.

This is the permanent copy for the 2A rebuild sequence. It is byte-identical
to ps/W3B-10-dc01-pki-sacl.ps1 apart from this header; run it after
2A-02-dc-object-acls.ps1.

"Directory Service Changes" auditing was already enabled on DC01, but 5136
only fires for objects that carry an audit ACE and the baseline PKI objects
carried none.

Objects covered:

  CN=Certificate Templates (container) + every template
  CN=Enrollment Services (container) + every CA enrollment service object
  CN=OID (container) + every OID object
  CN=KRA, CN=AIA, CN=CDP (containers)
  CN=NTAuthCertificates
  CN=CA01,CN=Computers (the CA computer object)

ACE: audit, Everyone, Success+Failure, CreateChild | DeleteChild |
WriteProperty | WriteDac | Delete | WriteOwner. Containers get an inheritable
ACE (CI); leaf objects get a non-inheritable one only when the inherited ACE
does not already reach them, so a write never produces duplicate events.

HOW THE SACL IS WRITTEN (this is the load-bearing detail):
  The ObjectSecurity setter silently commits an empty SACL and drops the ACE;
  SetSecurityDescriptorSddlForm rejects a second "S:" section. The path that
  persists on 20348 is: build the full descriptor as SDDL with the audit ACE
  inside the S: section, import it with SetSecurityDescriptorSddlForm(...,'All'),
  take GetSecurityDescriptorBinaryForm(), then InvokeSet('nTSecurityDescriptor',
  <bytes>) on an entry that has been RefreshCache'd. Measured in
  ps/W3B-10g-sacl-v4.ps1 (ObjectSecurity path: 0 ACEs; InvokeSet path: 1 ACE).

SeSecurityPrivilege must be held by the process; AdjustTokenPrivileges reports
success and sets ERROR_NOT_ALL_ASSIGNED (1300), so the script reads
GetLastWin32Error instead of trusting the return value.

-Apply is the default; -Remove strips every Everyone audit ACE again;
-Verify only reports. Log: C:\lab\export\events\pki-sacl-<mode>.txt
#>

param(
    [string]$Mac,
    [switch]$Remove,
    [switch]$Verify,
    [string]$OutDir = 'C:\lab\export\events'
)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$cfg = (Get-ADRootDSE).configurationNamingContext
$pks = "CN=Public Key Services,CN=Services,$cfg"
$mode = if ($Remove) { 'remove' } elseif ($Verify) { 'verify' } else { 'apply' }
$log = "$OutDir\pki-sacl-$mode.txt"
$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s); Write-Host $s }

L "=== PKI SACL $mode on $env:COMPUTERNAME at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ==="

$sig = @'
using System;
using System.Runtime.InteropServices;
public class W3bTokenPriv3 {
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
try { Add-Type -TypeDefinition $sig -ErrorAction Stop } catch {}
$priv = [W3bTokenPriv3]::Enable('SeSecurityPrivilege')
L "SeSecurityPrivilege (0=assigned): $priv"
if ($priv -ne 0) { throw "SeSecurityPrivilege not assigned ($priv)" }

# Everyone: CC=1 DC=2 WP=0x20 SD=0x10000 WD=0x40000 WO=0x80000  ->  0xD0023
$auditRights = '0xD0023'
$aceLeaf = "(AU;SAFA;$auditRights;;;WD)"
$aceInherit = "(AU;SAFACI;$auditRights;;;WD)"

function Read-SdInfo([string]$dn) {
    $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    $s = New-Object System.DirectoryServices.DirectorySearcher($de)
    $s.SearchScope = 'Base'; $s.PageSize = 1
    $s.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl -bor
                       [System.DirectoryServices.SecurityMasks]::Sacl -bor
                       [System.DirectoryServices.SecurityMasks]::Owner
    $r = $s.FindOne()
    if (-not $r) { throw "cannot read $dn" }
    $bytes = [byte[]]$r.Properties['ntsecuritydescriptor'][0]
    $acl = New-Object System.DirectoryServices.ActiveDirectorySecurity
    $acl.SetSecurityDescriptorBinaryForm($bytes)
    $own = @($acl.GetAuditRules($true, $false, [System.Security.Principal.SecurityIdentifier]) |
              Where-Object { $_.IdentityReference.Value -eq 'S-1-1-0' })
    $eff = @($acl.GetAuditRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
              Where-Object { $_.IdentityReference.Value -eq 'S-1-1-0' })
    return @{ Sddl = $acl.GetSecurityDescriptorSddlForm('All'); Own = $own; Effective = $eff }
}

function Split-Sddl([string]$sddl) {
    # O:... G:... D:... S:...  (G is optional). The S: section is always last.
    $idx = $sddl.IndexOf('S:')
    if ($idx -lt 0) { return @{ Head = $sddl; Sacl = 'S:AI'; Aces = @() } }
    $head = $sddl.Substring(0, $idx)
    $sacl = $sddl.Substring($idx)                 # e.g. S:AI(AU;...)(AU;...)
    $flags = 'AI'
    if ($sacl -match '^S:([A-Z]*)') { $flags = $Matches[1] }
    $aces = @([regex]::Matches($sacl, '\([^)]*\)') | ForEach-Object { $_.Value })
    return @{ Head = $head; Sacl = $sacl; Flags = $flags; Aces = $aces }
}

function Write-Sacl([string]$dn, [string]$ace, [switch]$Strip) {
    $info = Read-SdInfo $dn
    $parts = Split-Sddl $info.Sddl
    $aces = @($parts.Aces | Where-Object { $_ -notmatch ';;;WD\)$' })
    if (-not $Strip) { $aces += $ace }
    $sacl = 'S:' + $parts.Flags + ($aces -join '')
    $target = $parts.Head + $sacl

    $sec = New-Object System.DirectoryServices.ActiveDirectorySecurity
    $sec.SetSecurityDescriptorSddlForm($target, 'All')
    $bytes = $sec.GetSecurityDescriptorBinaryForm()

    $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    [void]$de.RefreshCache([string[]]@('nTSecurityDescriptor'))
    $de.InvokeSet('nTSecurityDescriptor', $bytes)
    $de.CommitChanges()
    return $target
}

# --- the object set -------------------------------------------------------
$targets = New-Object System.Collections.Generic.List[object]
function Add-Target([string]$name, [string]$dn, [string]$kind) {
    $targets.Add([pscustomobject]@{ Name = $name; Dn = $dn; Kind = $kind })
}

$containers = @('Certificate Templates', 'Enrollment Services', 'OID', 'KRA', 'AIA', 'CDP')
foreach ($c in $containers) {
    Add-Target -name "$c (container)" -dn "CN=$c,$pks" -kind 'container'
}
$children = @()
foreach ($c in @('Certificate Templates', 'Enrollment Services', 'OID')) {
    $children += @(Get-ADObject -SearchBase "CN=$c,$pks" -SearchScope OneLevel `
        -LDAPFilter '(objectClass=*)' -Properties name |
        Select-Object -ExpandProperty DistinguishedName)
}
foreach ($dn in $children) { Add-Target -name "child: $(($dn -split ',')[0])" -dn $dn -kind 'leaf' }
Add-Target -name 'NTAuthCertificates' -dn "CN=NTAuthCertificates,$pks" -kind 'leaf'
Add-Target -name 'CA01 computer object' -dn 'CN=CA01,CN=Computers,DC=lab,DC=local' -kind 'leaf'

L ("targets: {0} ({1} containers, {2} children, NTAuth and CA01)" -f $targets.Count, $containers.Count, $children.Count)

if ($Verify) {
    L ''
    L '--- audit ACEs, no change ---'
    foreach ($t in $targets) {
        try {
            $i = Read-SdInfo $t.Dn
            L ("{0,-44} own={1} effective={2}" -f $t.Name, $i.Own.Count, $i.Effective.Count)
        } catch { L ("{0,-44} FAILED: {1}" -f $t.Name, $_.Exception.Message) }
    }
    $out | Set-Content -Path $log -Encoding UTF8
    Write-Host "wrote $log"; Write-Host 'RESULT: PKI_SACL_VERIFY_DONE'
    return
}

$applied = 0; $skipped = 0; $failed = 0
foreach ($t in $targets) {
    try {
        if ($Remove) {
            [void](Write-Sacl $t.Dn -ace $null -Strip)
            $applied++
            L ("{0,-44} stripped" -f $t.Name)
            continue
        }
        $eff = @((Read-SdInfo $t.Dn).Effective | Where-Object {
            $isInheritOnly = ($_.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly)
            (-not $isInheritOnly) -and
            (([int]$_.ActiveDirectoryRights -band [int][System.DirectoryServices.ActiveDirectoryRights]::WriteProperty) -ne 0) -and
            ($_.ObjectType -eq [guid]::Empty)
        })
        # An effective ACE only counts when it is not inherit-only and covers
        # WriteProperty on all attributes. Computer objects inherit two
        # inherit-only ACEs for specific properties, which audit nothing here.
        if ($t.Kind -eq 'leaf' -and $eff.Count -gt 0) { $skipped++; continue }
        $ace = if ($t.Kind -eq 'container') { $aceInherit } else { $aceLeaf }
        [void](Write-Sacl $t.Dn -ace $ace)
        $after = (Read-SdInfo $t.Dn).Own.Count
        $applied++
        L ("{0,-44} ok  own={1}" -f $t.Name, $after)
    } catch {
        $failed++
        L ("{0,-44} FAILED: {1}" -f $t.Name, $_.Exception.Message)
    }
}

L ''
L ("applied={0} skipped(inherited)={1} failed={2}" -f $applied, $skipped, $failed)
L ''
L '--- verified effective coverage ---'
$noCoverage = 0
foreach ($t in $targets) {
    try {
        $i = Read-SdInfo $t.Dn
        if ($i.Effective.Count -eq 0) { $noCoverage++ }
        L ("{0,-44} own={1} effective={2}" -f $t.Name, $i.Own.Count, $i.Effective.Count)
    } catch { L ("{0,-44} FAILED: {1}" -f $t.Name, $_.Exception.Message) }
}
L ("objects without an effective audit ACE: {0}" -f $noCoverage)

$out | Set-Content -Path $log -Encoding UTF8
Write-Host "wrote $log"
Write-Host 'RESULT: PKI_SACL_DONE'
