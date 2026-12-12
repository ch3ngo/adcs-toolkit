<#
r3-23-dc-template-flag.ps1
R3 item 72 helper: read or change CT_FLAG_NO_SECURITY_EXTENSION (0x80000) in
msPKI-Enrollment-Flag on a template, through ADSI (the AD module's Get-ADObject
rejected the Configuration-NC DN on this build).
Actions: show | clear-nosecext | set-nosecext.
Run on DC01. Writes C:\lab\export\r3-tplflag-<tag>.txt.
#>
param(
    [string]$Template = 'ESC9-NoSecExt',
    [ValidateSet('show', 'clear-nosecext', 'set-nosecext')][string]$Action = 'show',
    [string]$Tag = 'r3'
)
$ErrorActionPreference = 'Continue'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null
$dn = "LDAP://CN=$Template,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local"
try { $de = [ADSI]$dn } catch { Say "ADSI_OPEN_FAILED $($_.Exception.Message)"; exit 1 }
$prop = $de.Properties['msPKI-Enrollment-Flag']
if ($null -eq $prop -or $prop.Count -eq 0) { Say "TEMPLATE_NOT_FOUND $Template"; exit 1 }
$before = [int]$prop.Value
Say ("host={0} template={1} action={2} tag={3} time={4}" -f $env:COMPUTERNAME, $Template, $Action, $Tag, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Say ("enroll_flag_before=0x{0:X} nosecext={1}" -f $before, [bool]($before -band 0x80000))
switch ($Action) {
    'clear-nosecext' { $n = $before -band (-bnot 0x80000); $de.Properties['msPKI-Enrollment-Flag'].Value = $n; $de.CommitChanges(); Say ("enroll_flag_set=0x{0:X}" -f $n) }
    'set-nosecext' { $n = $before -bor 0x80000; $de.Properties['msPKI-Enrollment-Flag'].Value = $n; $de.CommitChanges(); Say ("enroll_flag_set=0x{0:X}" -f $n) }
    default { Say 'action=show only' }
}
Start-Sleep -Seconds 1
$de2 = [ADSI]$dn
$after = [int]$de2.Properties['msPKI-Enrollment-Flag'].Value
Say ("enroll_flag_after=0x{0:X} nosecext={1}" -f $after, [bool]($after -band 0x80000))
$report | Set-Content "C:\lab\export\r3-tplflag-$Tag.txt" -Encoding UTF8
Say "WROTE C:\lab\export\r3-tplflag-$Tag.txt"
