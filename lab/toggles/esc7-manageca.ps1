<#
esc7-manageca.ps1
Grants or removes LAB\alice CA_ACCESS_ADMIN (Manage CA) and CA_ACCESS_OFFICER
(Manage Certificates) on LAB-CA01-CA.

The CA access rights are not filesystem or registry ACLs: they live in the
CA\Security REG_BINARY value as a self-relative security descriptor whose ACE
masks use the AD CS specific bits

    CA_ACCESS_ADMIN   = 0x00000001  (Manage CA)
    CA_ACCESS_OFFICER = 0x00000002  (Issue and manage certificates)
    CA_ACCESS_AUDITOR = 0x00000004
    CA_ACCESS_OPERATOR= 0x00000008

certutil -getreg CA\Security can read it but has no documented way to add a
single ACE, so the descriptor is edited in place through
System.Security.AccessControl.RawSecurityDescriptor. That keeps every existing
ACE (Administrators, Domain Admins, Enterprise Admins, Authenticated Users
Enroll) byte-for-byte intact.

  -On      add the ACE (vulnerable: alice can ManageCA)
  -Off     remove alice's ManageCA/ManageCertificates ACEs
  -Status  list the ACEs and their decoded masks

Previous state is recorded in C:\lab\state\esc7-manageca.json, the service is
restarted, and the resulting SDDL is printed.

Run on CA01 as local Administrator.
#>

param(
    [switch]$On,
    [switch]$Off,
    [switch]$Status,
    [string]$CAName = 'LAB-CA01-CA',
    [string]$Principal = 'LAB\alice'
)

$ErrorActionPreference = 'Stop'
$caKey = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$CAName"
$stateDir = 'C:\lab\state'
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
$statePath = Join-Path $stateDir 'esc7-manageca.json'
$mask = 0x3   # ManageCA | ManageCertificates

function Get-CaSecurity {
    (Get-ItemProperty -Path $caKey -Name Security).Security
}

function New-RawSd {
    param([byte[]]$Bytes)
    return [System.Security.AccessControl.RawSecurityDescriptor]::new($Bytes, 0)
}

function Get-PrincipalSid {
    param([string]$Name)
    (New-Object System.Security.Principal.NTAccount($Name)).Translate([System.Security.Principal.SecurityIdentifier])
}

function Show-State {
    $sd = New-RawSd (Get-CaSecurity)
    Write-Host ("SDDL: {0}" -f $sd.GetSddlForm([System.Security.AccessControl.AccessControlSections]::All))
    $sid = (Get-PrincipalSid $Principal).Value
    $found = $false
    Write-Host 'ACEs:'
    foreach ($ace in $sd.DiscretionaryAcl) {
        $s = $ace.SecurityIdentifier.Value
        $n = try { $ace.SecurityIdentifier.Translate([System.Security.Principal.NTAccount]).Value } catch { $s }
        $label = @()
        if ($ace.AccessMask -band 1) { $label += 'ManageCA' }
        if ($ace.AccessMask -band 2) { $label += 'ManageCertificates' }
        if ($ace.AccessMask -band 4) { $label += 'Auditor' }
        if ($ace.AccessMask -band 8) { $label += 'Operator' }
        if ($ace.AccessMask -band 0x100) { $label += 'Read' }
        if ($s -eq $sid) { $found = $true }
        Write-Host ("  {0,-34} mask=0x{1:X4} {2}" -f $n, $ace.AccessMask, ($label -join ','))
    }
    Write-Host "STATUS: esc7=$(if ($found) { 'ON' } else { 'OFF' }) principal=$Principal"
}

if (-not ($On -or $Off -or $Status)) { $Status = $true }
if ($Status) { Show-State; return }

$bytes = Get-CaSecurity
$sd = New-RawSd $bytes
$sid = Get-PrincipalSid $Principal
$before = $sd.GetSddlForm([System.Security.AccessControl.AccessControlSections]::All)

if ($On) {
    $ace = [System.Security.AccessControl.CommonAce]::new(
        [System.Security.AccessControl.AceFlags]::None,
        [System.Security.AccessControl.AceQualifier]::AccessAllowed,
        $mask, $sid, $false, $null)
    $sd.DiscretionaryAcl.InsertAce(0, $ace)
    Write-Host "added ManageCA+ManageCertificates (0x$('{0:X}' -f $mask)) for $Principal"
} else {
    $removed = 0
    for ($i = $sd.DiscretionaryAcl.Count - 1; $i -ge 0; $i--) {
        $a = $sd.DiscretionaryAcl[$i]
        if ($a.SecurityIdentifier.Value -ne $sid.Value) { continue }
        if (($a.AccessMask -band $mask) -eq 0) { continue }
        $sd.DiscretionaryAcl.RemoveAce($i)
        $removed++
    }
    Write-Host "removed $removed ACE(s) for $Principal"
}

$new = New-Object byte[] $sd.BinaryLength
$sd.GetBinaryForm($new, 0)

@{
    Toggle   = 'esc7-manageca'
    Setting  = "$caKey\Security"
    Before   = $before
    After    = $sd.GetSddlForm([System.Security.AccessControl.AccessControlSections]::All)
    At       = (Get-Date).ToString('s')
    Action   = $(if ($On) { 'On' } else { 'Off' })
} | ConvertTo-Json | Set-Content -Path $statePath -Encoding UTF8

Set-ItemProperty -Path $caKey -Name Security -Value $new -Type Binary
Restart-Service certsvc -Force
Start-Sleep -Seconds 8
Write-Host "certsvc=$((Get-Service certsvc).Status)"
Show-State
Write-Host 'RESULT: ESC7_TOGGLE_OK'
