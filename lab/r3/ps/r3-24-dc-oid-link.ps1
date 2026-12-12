<#
r3-24-dc-oid-link.ps1
R3 item 36 helper: show, clear or restore msDS-OIDToGroupLink on the ESC13 OID
object (issuance policy .106). Run on DC01.
Actions: show | clear | restore. Writes C:\lab\export\r3-oidlink-<tag>.txt.
#>
param(
    [ValidateSet('show', 'clear', 'restore')][string]$Action = 'show',
    [string]$Tag = 'r3',
    [string]$GroupDN = 'CN=ESC13-Admins,OU=Groups,DC=lab,DC=local'
)
$ErrorActionPreference = 'Continue'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null
$base = 'CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local'
$oid = Get-ADObject -SearchBase $base -Filter * -Properties msDS-OIDToGroupLink, displayName, msPKI-Cert-Template-OID -ErrorAction SilentlyContinue |
    Where-Object { $_.displayName -eq '106' -or $_.'msPKI-Cert-Template-OID' -like '*.106' } | Select-Object -First 1
if (-not $oid) { Say 'OID_OBJECT_NOT_FOUND'; exit 1 }
Say ("host={0} oid_dn={1} action={2} tag={3} time={4}" -f $env:COMPUTERNAME, $oid.DistinguishedName, $Action, $Tag, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Say ("link_before={0}" -f $(if ($oid.'msDS-OIDToGroupLink') { $oid.'msDS-OIDToGroupLink' } else { 'ABSENT' }))
switch ($Action) {
    'clear' { Set-ADObject -Identity $oid.DistinguishedName -Clear 'msDS-OIDToGroupLink'; Say 'link_cleared=yes' }
    'restore' { Set-ADObject -Identity $oid.DistinguishedName -Replace @{'msDS-OIDToGroupLink' = $GroupDN }; Say ("link_restored={0}" -f $GroupDN) }
    default { Say 'action=show only' }
}
$after = (Get-ADObject -Identity $oid.DistinguishedName -Properties msDS-OIDToGroupLink).'msDS-OIDToGroupLink'
Say ("link_after={0}" -f $(if ($after) { $after } else { 'ABSENT' }))
$report | Set-Content "C:\lab\export\r3-oidlink-$Tag.txt" -Encoding UTF8
Say "WROTE C:\lab\export\r3-oidlink-$Tag.txt"
