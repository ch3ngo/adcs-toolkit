<#
2C-53-dc01-esc9-upnswap.ps1
Wave 2C-tuned: the real ESC9-with-SID flow. Set alice's userPrincipalName to
administrator@lab.local (-Action set) so a User-template certificate is issued
with the SAN UPN administrator@lab.local while the CA writes alice's SID into
the security extension, then restore the UPN (-Action restore).

Run on DC01. Writes C:\lab\export\2C-esc9-upnswap-<tag>.txt and prints the same.
#>

param(
    [ValidateSet('set', 'restore', 'show')][string]$Action = 'show',
    [string]$Tag = 'esc9'
)

$ErrorActionPreference = 'Continue'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null

$target = 'administrator@lab.local'
$alice = Get-ADUser -Identity alice -Properties userPrincipalName
Say ("host={0} action={1} tag={2} time={3}" -f $env:COMPUTERNAME, $Action, $Tag, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Say ("upn_before={0}" -f $alice.UserPrincipalName)

switch ($Action) {
    'set' {
        Set-ADUser -Identity alice -UserPrincipalName $target
        Say "upn_set=$target"
    }
    'restore' {
        Set-ADUser -Identity alice -UserPrincipalName 'alice@lab.local'
        Say 'upn_restored=alice@lab.local'
    }
    default { Say 'action=show only' }
}

$after = (Get-ADUser -Identity alice -Properties userPrincipalName).UserPrincipalName
Say ("upn_after={0}" -f $after)

$report | Set-Content "C:\lab\export\2C-esc9-upnswap-$Tag.txt" -Encoding UTF8
Say "WROTE C:\lab\export\2C-esc9-upnswap-$Tag.txt"
