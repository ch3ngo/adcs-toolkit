<#
2C-51-dc01-esc15-clear.ps1
Wave 2C-tuned: clear msPKI-Certificate-Application-Policy on the ESC15-V1ESS
template so the CA no longer substitutes the template list for the requester's
application policies (the wave 3 block 6 lesson: with the attribute populated
the issued cert carries only the template EKU and ESC15 is not exercised).

Run on DC01. Writes C:\lab\export\2C-esc15-clear-<tag>.txt and prints the same.
#>

param([string]$Tag = 'esc15')

$ErrorActionPreference = 'Continue'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null

Say ("host={0} tag={1} time={2}" -f $env:COMPUTERNAME, $Tag, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
$dn = 'CN=ESC15-V1ESS,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local'
$tpl = Get-ADObject -Identity $dn -Properties msPKI-Certificate-Application-Policy, msPKI-Certificate-Template -ErrorAction SilentlyContinue
if (-not $tpl) { Say 'TEMPLATE_NOT_FOUND'; exit 1 }
$before = $tpl.'msPKI-Certificate-Application-Policy'
Say ("app_policy_before={0}" -f $(if ($before) { $before -join ';' } else { 'ABSENT' }))
Say ("template_schema={0}" -f $tpl.'msPKI-Certificate-Template')

Set-ADObject -Identity $dn -Clear 'msPKI-Certificate-Application-Policy'
$after = (Get-ADObject -Identity $dn -Properties msPKI-Certificate-Application-Policy).'msPKI-Certificate-Application-Policy'
Say ("app_policy_after={0}" -f $(if ($after) { $after -join ';' } else { 'ABSENT' }))

$report | Set-Content "C:\lab\export\2C-esc15-clear-$Tag.txt" -Encoding UTF8
Say "WROTE C:\lab\export\2C-esc15-clear-$Tag.txt"
