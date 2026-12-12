<#
r2-31-dc01-esc4-remediate.ps1
Item 10: remediate ESC4 on ESC4-Writable by removing alice's GenericAll ACE.
  -Mode remove   save the current SD, remove the ACE, verify
  -Mode restore  put the saved SD back
#>
param([ValidateSet('remove','restore','show')][string]$Mode = 'show')
$ErrorActionPreference = 'Continue'
$out = "C:\lab\export\r2\31-esc4-$Mode.txt"
New-Item -ItemType Directory -Force -Path (Split-Path $out) | Out-Null
$L = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $L.Add($s); Write-Host $s }
$cfg=(Get-ADRootDSE).configurationNamingContext
$dn="CN=ESC4-Writable,CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$b64='C:\lab\export\r2\31-esc4-sd-before.b64'
Say ("== host={0} mode={1} time={2} ==" -f $env:COMPUTERNAME,$Mode,(Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
$o=Get-ADObject $dn -Properties nTSecurityDescriptor
$sd=$o.nTSecurityDescriptor
Say "== ACEs before =="
$sd.Access | ForEach-Object { Say ("  {0} {1} {2}" -f $_.AccessControlType,$_.IdentityReference,$_.ActiveDirectoryRights) }

if ($Mode -eq 'remove') {
    [Convert]::ToBase64String($sd.GetSecurityDescriptorBinaryForm()) | Set-Content $b64 -Encoding ASCII
    Say ("saved_sd_b64_bytes={0}" -f (Get-Item $b64).Length)
    $alice = (New-Object System.Security.Principal.NTAccount('LAB\alice')).Translate([System.Security.Principal.SecurityIdentifier])
    $rules = @($sd.Access | Where-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value -eq $alice.Value -and $_.ActiveDirectoryRights -match 'GenericAll' })
    Say ("alice_genericall_rules={0}" -f $rules.Count)
    foreach ($r in $rules) { [void]$sd.RemoveAccessRule($r) }
    Set-ADObject $dn -Replace @{nTSecurityDescriptor=[byte[]]$sd.GetSecurityDescriptorBinaryForm()}
    Say 'removed'
}

if ($Mode -eq 'restore') {
    $bytes=[Convert]::FromBase64String((Get-Content $b64 -Raw).Trim())
    Set-ADObject $dn -Replace @{nTSecurityDescriptor=$bytes}
    Say 'restored'
}

$o2=Get-ADObject $dn -Properties nTSecurityDescriptor
Say "== ACEs after =="
$o2.nTSecurityDescriptor.Access | ForEach-Object { Say ("  {0} {1} {2}" -f $_.AccessControlType,$_.IdentityReference,$_.ActiveDirectoryRights) }
Say 'RESULT: R2_ESC4_DONE'
$L -join "`r`n" | Set-Content $out -Encoding UTF8
