<#
r3-22-dc-upn.ps1
R3 item 72 helper: set or restore a user's userPrincipalName on DC01 so a
User/ESC9 certificate is issued with the swapped UPN in its SAN.

Actions: show | set | restore. Restore always writes <User>@lab.local.
Run on DC01. Writes C:\lab\export\r3-upn-<tag>.txt.
#>
param(
    [ValidateSet('show', 'set', 'restore')][string]$Action = 'show',
    [string]$User = 'alice',
    [string]$Upn = 'administrator@lab.local',
    [string]$Tag = 'r3'
)
$ErrorActionPreference = 'Continue'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null
$u = Get-ADUser -Identity $User -Properties userPrincipalName -ErrorAction SilentlyContinue
if (-not $u) { Say "USER_NOT_FOUND $User"; exit 1 }
Say ("host={0} user={1} action={2} tag={3} time={4}" -f $env:COMPUTERNAME, $User, $Action, $Tag, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Say ("upn_before={0}" -f $u.UserPrincipalName)
switch ($Action) {
    'set' { Set-ADUser -Identity $User -UserPrincipalName $Upn; Say "upn_set=$Upn" }
    'restore' { $r = "$User@lab.local"; Set-ADUser -Identity $User -UserPrincipalName $r; Say "upn_restored=$r" }
    default { Say 'action=show only' }
}
$after = (Get-ADUser -Identity $User -Properties userPrincipalName).UserPrincipalName
Say ("upn_after={0}" -f $after)
$report | Set-Content "C:\lab\export\r3-upn-$Tag.txt" -Encoding UTF8
Say "WROTE C:\lab\export\r3-upn-$Tag.txt"
