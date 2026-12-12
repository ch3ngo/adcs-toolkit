<#
95-fix-dns.ps1
Removes the stale A records that DC01 registered for its NAT address
(10.0.0.15) during promotion, and prints the lab.local zone.

Why: lab.local and dc01.lab.local resolved to both 10.0.0.10 and 10.0.0.15.
Domain members then tried Kerberos against 10.0.0.15, which is not reachable
from them, and the machine account secure channel broke
(Test-ComputerSecureChannel -Repair failed, and scheduled tasks could not be
registered with domain credentials).

Run on DC01.
#>

$ErrorActionPreference = 'Stop'
$Zone = 'lab.local'
$NatIp = '10.0.0.15'

foreach ($n in @('@', 'dc01', 'ca01', 'srv01')) {
    $recs = Get-DnsServerResourceRecord -ZoneName $Zone -Name $n -RRType A -ErrorAction SilentlyContinue |
            Where-Object { $_.RecordData.IPv4Address -eq $NatIp }
    foreach ($r in $recs) {
        Remove-DnsServerResourceRecord -ZoneName $Zone -InputObject $r -Force
        Write-Host "removed A $n -> $NatIp"
    }
}

Write-Host "--- lab.local A records ---"
Get-DnsServerResourceRecord -ZoneName $Zone -RRType A |
    Select-Object HostName, @{n='IPv4';e={$_.RecordData.IPv4Address}} |
    Format-Table -AutoSize | Out-String | Write-Host

Write-Host "--- lab.local name servers ---"
Get-DnsServerResourceRecord -ZoneName $Zone -RRType NS |
    Select-Object HostName, @{n='NS';e={$_.RecordData.NameServer}} |
    Format-Table -AutoSize | Out-String | Write-Host

Write-Host "RESULT: DNS_FIX_OK"
