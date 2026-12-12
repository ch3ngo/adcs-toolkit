<#
4bc-33-dns-dump.ps1
Block 4bc row 33: dump the dNSProperty values of the lab.local zone as hex (one
value per line) and the zone's AllowUpdate as the DNS server reports it.
Run on DC01. Writes C:\lab\export\4bc-dns-<tag>.txt.
#>
param([string]$Tag = 'base')
$ErrorActionPreference = 'Continue'
$zoneDn = 'DC=lab.local,CN=MicrosoftDNS,DC=DomainDnsZones,DC=lab,DC=local'
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null
$out = "C:\lab\export\4bc-dns-$Tag.txt"
"tag=$Tag time=$(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')" | Set-Content $out -Encoding UTF8
$de = [ADSI]"LDAP://$zoneDn"
$vals = $de.Properties['dNSProperty'].Value
"count=$($vals.Count)" | Add-Content $out -Encoding UTF8
$i = 0
foreach ($v in $vals) {
    $hex = ($v | ForEach-Object { $_.ToString('x2') }) -join ''
    "value[$i]=$hex" | Add-Content $out -Encoding UTF8
    $i++
}
try {
    $z = Get-WmiObject -Namespace root\MicrosoftDNS -Class MicrosoftDNS_Zone -Filter "Name='lab.local'"
    "wmi_allowupdate=$($z.AllowUpdate)" | Add-Content $out -Encoding UTF8
} catch { "wmi_error=$($_.Exception.Message)" | Add-Content $out -Encoding UTF8 }
Write-Host "WROTE $out"
