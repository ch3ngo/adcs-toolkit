<#
r2-30-ca01-officer-reg.ps1
Item 6, second route: the COM object on this build only exposes ICertAdmin
(no SetOfficerRights). MS-CSRA 3.1.4.2.13 says the server stores the enrollment
agent rights in Config_Permissions_Enrollment_Agent_Rights, so write that value
directly as a marshaled security descriptor and restart CertSvc.

ACE layout per the PSCertutil research parser: trustee SID (the agent), then
application data = DWORD cSid, cSid target SIDs, optional UTF-16 template name.

Mode: set | clear | show
#>
param([ValidateSet('set','clear','show')][string]$Mode = 'show')
$ErrorActionPreference = 'Continue'
$out = "C:\lab\export\r2\30-officer-reg-$Mode.txt"
$L = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $L.Add($s); Write-Host $s }
$caName = 'LAB-CA01-CA'
$cfgKey = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$caName"
$valueName = 'Config_Permissions_Enrollment_Agent_Rights'

function Get-Sid([string]$n) { (New-Object System.Security.Principal.NTAccount($n)).Translate([System.Security.Principal.SecurityIdentifier]) }
function Sid-Bytes($sid) { $b = New-Object byte[] $sid.BinaryLength; $sid.GetBinaryForm($b, 0); return ,$b }

function Build-AgentSd([string]$agent, [string[]]$targets, [string]$template) {
    $ab = Sid-Bytes (Get-Sid $agent)
    $op = New-Object System.Collections.Generic.List[byte]
    $op.AddRange([BitConverter]::GetBytes([uint32]$targets.Count))
    foreach ($t in $targets) { $op.AddRange((Sid-Bytes (Get-Sid $t))) }
    if ($template) { $op.AddRange([Text.Encoding]::Unicode.GetBytes($template)) }
    $aceSize = 4 + 4 + $ab.Length + $op.Count
    $ace = New-Object System.Collections.Generic.List[byte]
    $ace.Add(0); $ace.Add(0)
    $ace.AddRange([BitConverter]::GetBytes([uint16]$aceSize))
    $ace.AddRange([BitConverter]::GetBytes([uint32]1))
    $ace.AddRange($ab); $ace.AddRange($op)
    $aclSize = 8 + $aceSize
    $acl = New-Object System.Collections.Generic.List[byte]
    $acl.Add(2); $acl.Add(0)
    $acl.AddRange([BitConverter]::GetBytes([uint16]$aclSize))
    $acl.AddRange([BitConverter]::GetBytes([uint16]1))
    $acl.AddRange([BitConverter]::GetBytes([uint16]0))
    $acl.AddRange($ace)
    $rawAcl = New-Object System.Security.AccessControl.RawAcl($acl.ToArray(), 0)
    $sd = New-Object System.Security.AccessControl.RawSecurityDescriptor([System.Security.AccessControl.ControlFlags]'DiscretionaryAclPresent', $null, $null, $null, $rawAcl)
    $b = New-Object byte[] $sd.BinaryLength
    $sd.GetBinaryForm($b, 0)
    return ,$b
}

Say ("== host={0} mode={1} time={2} ==" -f $env:COMPUTERNAME,$Mode,(Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Say ("== value before: present={0}" -f ((Get-Item $cfgKey).Property -contains $valueName))

if ($Mode -eq 'set') {
    $sd = Build-AgentSd 'LAB\alice' @('LAB\alice') 'W3B10-800-v1-ra0'
    Say ("sd_bytes={0}" -f $sd.Length)
    Say ("sd_hex={0}" -f (($sd | ForEach-Object { $_.ToString('x2') }) -join ''))
    # round-trip check with the PSCertutil parser logic
    $rsd = New-Object System.Security.AccessControl.RawSecurityDescriptor($sd, 0)
    foreach ($a in $rsd.DiscretionaryAcl) {
        Say ("ace type={0} sid={1} opaque_len={2}" -f $a.AceType, $a.SecurityIdentifier.Value, $a.OpaqueLength)
        $ab = New-Object byte[] $a.BinaryLength; $a.GetBinaryForm($ab,0)
        $off = $a.BinaryLength - $a.OpaqueLength
        $c = [BitConverter]::ToUInt32($ab[$off..($off+3)],0)
        Say ("  parsed cSid={0} opaqueHex={1}" -f $c, (($ab[$off..($ab.Length-1)] | ForEach-Object { $_.ToString('x2') }) -join ''))
    }
    Set-ItemProperty -Path $cfgKey -Name $valueName -Value $sd -Type Binary
    Say ("== value after: present={0}" -f ((Get-Item $cfgKey).Property -contains $valueName))
}

if ($Mode -eq 'clear') {
    Remove-ItemProperty -Path $cfgKey -Name $valueName -ErrorAction SilentlyContinue
    Say ("== value after clear: present={0}" -f ((Get-Item $cfgKey).Property -contains $valueName))
}

Say "== restart CertSvc =="
Restart-Service CertSvc -Force
Start-Sleep -Seconds 20
Say ((Get-Service CertSvc).Status)
Say (certutil -ping 2>&1 | Out-String)
Say 'RESULT: R2_OFFICER_REG_DONE'
$L -join "`r`n" | Set-Content $out -Encoding UTF8
