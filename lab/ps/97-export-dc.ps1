<#
97-export-dc.ps1
Exports the AD configuration that the blog post and later waves need as text:
domain and forest summary, users, DNS zones, machine account quota, site/subnet.
Written to C:\lab\export\ so build.sh can pull it back with guestcontrol copyfrom.
#>

$ErrorActionPreference = 'Stop'
$Out = 'C:\lab\export'
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Import-Module ActiveDirectory -ErrorAction Stop

$domain = Get-ADDomain
$forest = Get-ADForest
$dom = $domain.DistinguishedName

$lines = @()
$lines += "=== Get-ADDomain (DC01, $(Get-Date -Format 'dd/MM/yyyy HH:mm')) ==="
$lines += ($domain | Select-Object DNSRoot, NetBIOSName, Forest, DomainMode, ForestMode,
           PDCEmulator, RIDMaster, InfrastructureMaster, DistinguishedName) |
          Format-List | Out-String
$lines += "=== Get-ADForest ==="
$lines += ($forest | Select-Object RootDomain, ForestMode, GlobalCatalogs, SchemaMaster,
           DomainNamingMaster, Domains) | Format-List | Out-String
$lines += "=== Domain controllers ==="
$lines += (Get-ADDomainController -Filter * | Select-Object Name, IPv4Address, Site,
           IsGlobalCatalog, OperatingSystemVersion) | Format-Table -AutoSize | Out-String
$lines += "=== Users ==="
$lines += (Get-ADUser -Filter * -Properties PasswordNeverExpires, MemberOf |
           Select-Object SamAccountName, Enabled, PasswordNeverExpires, DistinguishedName) |
          Format-Table -AutoSize | Out-String
$lines += "=== Groups (Domain Admins / Enterprise Admins / Protected Users) ==="
foreach ($g in 'Domain Admins','Enterprise Admins','Protected Users','Cert Publishers') {
    $m = Get-ADGroupMember -Identity $g -ErrorAction SilentlyContinue
    $lines += "$g : " + (($m | Select-Object -ExpandProperty SamAccountName) -join ', ')
}
$lines += "=== ms-DS-MachineAccountQuota ==="
$q = (Get-ADObject -Identity $dom -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'
$lines += "ms-DS-MachineAccountQuota = $q"
$lines += "=== DNS zones ==="
$lines += (Get-DnsServerZone | Select-Object ZoneName, ZoneType, IsDsIntegrated,
           DynamicUpdate) | Format-Table -AutoSize | Out-String
$lines += "=== lab.local A records ==="
$lines += (Get-DnsServerResourceRecord -ZoneName 'lab.local' -RRType A |
           Select-Object HostName, RecordType, @{n='IPv4';e={$_.RecordData.IPv4Address}}) |
          Format-Table -AutoSize | Out-String
$lines += "=== ms-DS-MachineAccountQuota and functional levels are shown above ==="

$text = $lines -join "`r`n"
$text | Out-File -FilePath "$Out\ad-domain-forest.txt" -Encoding utf8
Write-Host $text
Write-Host "RESULT: EXPORT_DC_OK"
