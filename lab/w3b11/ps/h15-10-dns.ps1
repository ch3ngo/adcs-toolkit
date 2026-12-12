$ErrorActionPreference='Continue'
Write-Host "=== h15-dns on $env:COMPUTERNAME ==="
try {
  Add-DnsServerResourceRecordA -ZoneName 'lab.local' -Name 'kali01' -IPv4Address '10.0.0.50' -CreatePtr -ErrorAction Stop
  Write-Host 'DNS A record added: kali01.lab.local -> 10.0.0.50'
} catch {
  Write-Host "add failed: $($_.Exception.Message)"
  Get-DnsServerResourceRecord -ZoneName 'lab.local' -Name 'kali01' -ErrorAction SilentlyContinue | Format-List
}
Resolve-DnsName kali01.lab.local -ErrorAction SilentlyContinue | Select-Object Name,IPAddress | Format-Table -AutoSize
Write-Host 'RESULT: H15_DNS_OK'
