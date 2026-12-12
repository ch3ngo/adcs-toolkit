<#
2C-52-dc01-esc15-clear2.ps1
Wave 2C-tuned: clear msPKI-Certificate-Application-Policy on ESC15-V1ESS.
Second attempt: 2C-51 failed because Get-ADObject -Identity with the full DN
threw ArgumentException on this DC module version; this version resolves the
template by search instead.

Run on DC01. Writes C:\lab\export\2C-esc15-clear-<tag>.txt and prints the same.
#>

param([string]$Tag = 'esc15')

$ErrorActionPreference = 'Continue'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null

Say ("host={0} tag={1} time={2}" -f $env:COMPUTERNAME, $Tag, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
$sb = 'CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local'
$tpl = Get-ADObject -Filter "name -eq 'ESC15-V1ESS'" -SearchBase $sb -Properties msPKI-Certificate-Application-Policy -ErrorAction SilentlyContinue
if (-not $tpl) { Say 'TEMPLATE_NOT_FOUND'; exit 1 }
Say ("template_dn={0}" -f $tpl.DistinguishedName)
$before = $tpl.'msPKI-Certificate-Application-Policy'
Say ("app_policy_before={0}" -f $(if ($before) { $before -join ';' } else { 'ABSENT' }))

Set-ADObject -Identity $tpl.DistinguishedName -Clear 'msPKI-Certificate-Application-Policy'
$after = (Get-ADObject -Identity $tpl.DistinguishedName -Properties msPKI-Certificate-Application-Policy).'msPKI-Certificate-Application-Policy'
Say ("app_policy_after={0}" -f $(if ($after) { $after -join ';' } else { 'ABSENT' }))

$report | Set-Content "C:\lab\export\2C-esc15-clear-$Tag.txt" -Encoding UTF8
Say "WROTE C:\lab\export\2C-esc15-clear-$Tag.txt"
