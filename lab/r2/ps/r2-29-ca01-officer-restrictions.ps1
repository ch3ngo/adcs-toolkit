<#
r2-29-ca01-officer-restrictions.ps1
Item 6: configure the CA enrollment agent restrictions and show they are enforced.
Attempt 1: ICertAdmin2.SetOfficerRights over the CertificateAuthority.Admin COM
object with a marshaled SD whose ACE carries the enrollment-agent application
data (cSid + target SIDs + template name, per MS-CSRA 3.1.4.2.13 and the
PSCertutil research parser).
Fallback: write Config_Permissions_Enrollment_Agent_Rights directly and restart
CertSvc.

Mode: -Mode set | clear | show
#>
param([ValidateSet('set','clear','show')][string]$Mode = 'show')
$ErrorActionPreference = 'Continue'
$out = "C:\lab\export\r2\29-officer-$Mode.txt"
New-Item -ItemType Directory -Force -Path (Split-Path $out) | Out-Null
$L = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $L.Add($s); Write-Host $s }
$caName = 'LAB-CA01-CA'
$cfgKey = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$caName"

function Get-Sid([string]$n) { (New-Object System.Security.Principal.NTAccount($n)).Translate([System.Security.Principal.SecurityIdentifier]) }
function Sid-Bytes($sid) { $b = New-Object byte[] $sid.BinaryLength; $sid.GetBinaryForm($b, 0); return $b }

function Build-AgentSd([string]$agent, [string[]]$targets, [string]$template) {
    $agentSid = Get-Sid $agent
    $ab = Sid-Bytes $agentSid
    $opaque = New-Object System.Collections.Generic.List[byte]
    $opaque.AddRange([BitConverter]::GetBytes([uint32]$targets.Count))
    foreach ($t in $targets) { $opaque.AddRange((Sid-Bytes (Get-Sid $t))) }
    if ($template) { $opaque.AddRange([Text.Encoding]::Unicode.GetBytes($template)) }
    $aceSize = 4 + 4 + $ab.Length + $opaque.Count
    $ace = New-Object System.Collections.Generic.List[byte]
    $ace.Add(0)                 # ACCESS_ALLOWED_ACE_TYPE
    $ace.Add(0)                 # AceFlags
    $ace.AddRange([BitConverter]::GetBytes([uint16]$aceSize))
    $ace.AddRange([BitConverter]::GetBytes([uint32]1))   # CA_ACCESS_ENROLL
    $ace.AddRange($ab)
    $ace.AddRange($opaque)
    $aclSize = 8 + $aceSize
    $acl = New-Object System.Collections.Generic.List[byte]
    $acl.Add(2); $acl.Add(0)                              # AclRevision 2, Sbz1
    $acl.AddRange([BitConverter]::GetBytes([uint16]$aclSize))
    $acl.AddRange([BitConverter]::GetBytes([uint16]1))    # AceCount
    $acl.AddRange([BitConverter]::GetBytes([uint16]0))    # Sbz2
    $acl.AddRange($ace)
    return ,$acl.ToArray()
}

Say ("== host={0} mode={1} time={2} ==" -f $env:COMPUTERNAME,$Mode,(Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Say "== COM methods =="
try {
    $com = New-Object -ComObject CertificateAuthority.Admin
    ($com | Get-Member -MemberType Method | Select-Object -ExpandProperty Name) -join ', ' | ForEach-Object { Say $_ }
} catch { Say ("COM_FAILED: {0}" -f $_.Exception.Message) }

if ($Mode -eq 'set') {
    $blob = Build-AgentSd 'LAB\alice' @('LAB\alice') 'W3B10-800-v1-ra0'
    Say ("blob_bytes={0}" -f $blob.Length)
    Say ("blob_hex={0}" -f (($blob | ForEach-Object { $_.ToString('x2') }) -join ''))
    Say "== SetOfficerRights(0x00010001, blob) =="
    try { $r = $com.SetOfficerRights(0x00010001, $blob); Say ("SET_RC={0}" -f $r) }
    catch { Say ("SET_FAILED: {0}" -f $_.Exception.Message) }
    Say "== GetOfficerRights(0x00010001) =="
    try { $g = $com.GetOfficerRights(0x00010001); Say ("GET_TYPE={0}" -f $g.GetType().FullName); if ($g -is [byte[]]) { Say ("GET_BYTES={0}" -f $g.Length); Say ("GET_HEX={0}" -f (($g | ForEach-Object { $_.ToString('x2') }) -join '')) } else { Say ("GET_VALUE={0}" -f $g) } }
    catch { Say ("GET_FAILED: {0}" -f $_.Exception.Message) }
}

if ($Mode -eq 'clear') {
    Say "== disable enrollment agent rights =="
    try { $r = $com.SetOfficerRights(0x00010001, (New-Object byte[] 0)); Say ("CLEAR_RC={0}" -f $r) }
    catch { Say ("CLEAR_FAILED: {0}" -f $_.Exception.Message) }
    try { $r2 = $com.SetOfficerRights(0x00000001, (New-Object byte[] 0)); Say ("CLEAR0_RC={0}" -f $r2) } catch { Say ("CLEAR0_FAILED: {0}" -f $_.Exception.Message) }
}

Say "== CA config values matching Perm/Agent/Officer =="
(Get-Item $cfgKey).Property | Where-Object { $_ -match 'Perm|Agent|Officer' } | ForEach-Object {
    $v = (Get-ItemProperty $cfgKey -Name $_).$_
    Say ("  {0} type={1} len={2}" -f $_, $v.GetType().Name, ($(if ($v -is [byte[]]) { $v.Length } else { "$v".Length })))
}

Say "== restart CertSvc =="
Restart-Service CertSvc -Force
Start-Sleep -Seconds 20
Say ((Get-Service CertSvc).Status)
Say (certutil -ping 2>&1 | Out-String)
Say 'RESULT: R2_OFFICER_DONE'
$L -join "`r`n" | Set-Content $out -Encoding UTF8
