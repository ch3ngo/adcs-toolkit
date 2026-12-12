<#
2C-01-dns-fix.ps1
Wave 2C step 0b: find and remove the source of the stale 10.0.0.15 answer
for dc01.lab.local, then verify resolution on this host.

Residual from wave 2B (evidence/02-config/2B/2B-dns-kra-fix.txt): after the
lab.local zone was cleaned, DC01's own resolver still answered 10.0.0.15 for
dc01.lab.local and for lab.local. The zone dump showed only 10.0.0.10, so the
answer comes from outside the zone. This script checks every candidate:

  1. hosts file entries
  2. client resolver cache (ipconfig /displaydns)
  3. A records in lab.local AND _msdcs.lab.local, all partitions
  4. any other zone that could answer
  5. the NAT adapter's "Register this connection's address in DNS" setting
  6. conditional forwarders / NRPT

Then it fixes what it found: removes 10.0.3.x hosts lines, disables DNS
registration on the NAT adapter, removes any remaining 10.0.3.x A record,
flushes the cache, and verifies with Resolve-DnsName against 10.0.0.10.

Run on DC01, CA01 and SRV01. On CA01/SRV01 it only flushes the cache and
verifies (the fix is on DC01). Re-runnable. Writes
C:\lab\export\2C-01-dns-<host>.txt.
#>

$ErrorActionPreference = 'Continue'
$hostName = $env:COMPUTERNAME
$zone = 'lab.local'
$dcIp = '10.0.0.10'
$natPrefix = '10.0.3.'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
function Section { param([string]$s) Say ''; Say "=== $s ===" }
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null

Section "HOST"
Say "host=$hostName time=$(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"

# ------------------------------------------------------- 1. hosts file ---
Section "HOSTS FILE"
$hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
$hostsLines = @(Get-Content $hosts -ErrorAction SilentlyContinue)
$suspect = @($hostsLines | Where-Object { $_ -match '10\.0\.3\.' -and $_ -notmatch '^\s*#' })
Say ("hosts_suspect_lines={0}" -f $suspect.Count)
foreach ($l in $suspect) { Say ("  {0}" -f $l) }

# ------------------------------------------------ 2. resolver cache ---
Section "RESOLVER CACHE"
$dnsDump = (& ipconfig /displaydns 2>&1 | Out-String)
$cacheHits = @(($dnsDump -split "`r?`n") | Where-Object { $_ -match '10\.0\.3\.' })
Say ("cache_10_0_3_lines={0}" -f $cacheHits.Count)
foreach ($l in ($cacheHits | Select-Object -First 10)) { Say ("  {0}" -f $l.Trim()) }

# ------------------------------------ 3/4. zone records, all zones ---
Section "DNS ZONES"
$zones = @()
try { $zones = @(Get-DnsServerZone -ErrorAction Stop) } catch { Say ("zone_enum_failed={0}" -f $_.Exception.Message) }
foreach ($z in $zones) { Say ("zone={0} type={1} partition={2} dynamic={3}" -f $z.ZoneName, $z.ZoneType, $z.DirectoryPartitionName, $z.IsDsIntegrated) }

Section "A RECORDS WITH 10.0.3.x"
$staleRecords = New-Object System.Collections.Generic.List[object]
foreach ($z in ($zones | Where-Object { $_.ZoneType -eq 'Primary' -or $_.ZoneType -eq 'Forwarder' -or $_.IsDsIntegrated })) {
    try {
        $recs = Get-DnsServerResourceRecord -ZoneName $z.ZoneName -RRType A -ErrorAction Stop
        foreach ($r in $recs) {
            $ip = $r.RecordData.IPv4Address.IPAddressToString
            if ($ip -like "$natPrefix*") {
                Say ("stale zone={0} name={1} ip={2} type={3}" -f $z.ZoneName, $r.HostName, $ip, $r.RecordType)
                $staleRecords.Add([pscustomobject]@{ Zone = $z.ZoneName; Name = $r.HostName; Ip = $ip; Record = $r })
            }
        }
    } catch { }
}

Section "CONDITIONAL FORWARDERS / NRPT"
try { Get-DnsServerForwarder -ErrorAction SilentlyContinue | ForEach-Object { Say ("forwarder={0}" -f ($_.IPAddress -join ',')) } } catch {}
try {
    Get-DnsServerZone -ErrorAction SilentlyContinue | Where-Object { $_.ZoneType -eq 'Forwarder' } |
        ForEach-Object { Say ("conditional_forwarder_zone={0} master={1}" -f $_.ZoneName, ($_.MasterServers -join ',')) }
} catch {}
try { Get-DnsClientNrptRule -ErrorAction SilentlyContinue | ForEach-Object { Say ("nrpt={0} names={1}" -f $_.Name, ($_.Namespace -join ',')) } } catch {}

# ------------------------------------- 5. NAT adapter registration ---
Section "ADAPTERS"
$nats = @()
try { $nats = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.IPAddress -like "$natPrefix*" }) } catch {}
Say ("nat_addresses={0}" -f $nats.Count)
foreach ($a in $nats) { Say ("  if={0} index={1} ip={2}" -f $a.InterfaceAlias, $a.InterfaceIndex, $a.IPAddress) }

$natFixed = 0
foreach ($a in $nats) {
    $idx = $a.InterfaceIndex
    try {
        $cur = Get-DnsClient -InterfaceIndex $idx -ErrorAction Stop
        Say ("  adapter={0} RegisterThisConnectionsAddress={1}" -f $a.InterfaceAlias, $cur.RegisterThisConnectionsAddress)
        if ($cur.RegisterThisConnectionsAddress) {
            Set-DnsClient -InterfaceIndex $idx -RegisterThisConnectionsAddress $false -ErrorAction Stop
            Say ("  FIXED: disabled RegisterThisConnectionsAddress on index {0}" -f $idx)
            $natFixed++
        }
    } catch { Say ("  register_query_failed index={0}: {1}" -f $idx, $_.Exception.Message) }

    # Belt and braces at the registry layer the cmdlet writes.
    try {
        $guid = (Get-NetAdapter -InterfaceIndex $idx -ErrorAction Stop).InterfaceGuid
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid"
        if (Test-Path $key) {
            Set-ItemProperty -Path $key -Name 'RegistrationEnabled' -Value 0 -Type DWord -ErrorAction SilentlyContinue
            Set-ItemProperty -Path $key -Name 'DisableDynamicUpdate' -Value 1 -Type DWord -ErrorAction SilentlyContinue
            Say ("  registry: $key RegistrationEnabled=0 DisableDynamicUpdate=1")
            $natFixed++
        }
    } catch { Say ("  registry_fix_failed: {0}" -f $_.Exception.Message) }
}

# ------------------------------------------------------------- FIXES ---
Section "APPLY FIXES"
# hosts
if ($suspect.Count -gt 0) {
    Copy-Item $hosts "$hosts.2C-backup" -Force
    $clean = @($hostsLines | Where-Object { -not ($_ -match '10\.0\.3\.' -and $_ -notmatch '^\s*#') })
    Set-Content -Path $hosts -Value $clean -Encoding ASCII
    Say ("hosts_removed={0} backup={1}.2C-backup" -f $suspect.Count, $hosts)
} else { Say 'hosts_removed=0' }

# stale zone records
$removed = 0
if ($hostName -eq 'DC01') {
    foreach ($s in $staleRecords) {
        try {
            Remove-DnsServerResourceRecord -ZoneName $s.Zone -InputObject $s.Record -Force -ErrorAction Stop
            Say ("removed zone={0} name={1} ip={2}" -f $s.Zone, $s.Name, $s.Ip)
            $removed++
        } catch { Say ("remove_failed zone={0} name={1}: {2}" -f $s.Zone, $s.Name, $_.Exception.Message) }
    }
} else { Say 'zone_review_skipped=not DC01' }
Say ("zone_records_removed={0}" -f $removed)

# cache
& ipconfig /flushdns 2>&1 | Out-Null
try { Clear-DnsClientCache -ErrorAction SilentlyContinue } catch {}
Say 'cache_flushed'

# Also ask the DNS server to reload the zone so a just-deleted record cannot
# be served from an in-memory copy.
if ($hostName -eq 'DC01') {
    try { Restart-Service DNS -Force -ErrorAction Stop; Say 'dns_service_restarted' } catch { Say ("dns_restart_failed={0}" -f $_.Exception.Message) }
    Start-Sleep -Seconds 5
}

# ------------------------------------------------------- VERIFICATION ---
Section "RESOLUTION AFTER (server $dcIp)"
Start-Sleep -Seconds 2
foreach ($h in @('dc01.lab.local', 'ca01.lab.local', 'srv01.lab.local', 'lab.local')) {
    try {
        $a = @(Resolve-DnsName -Name $h -Server $dcIp -Type A -ErrorAction Stop |
            Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress })
        $bad = @($a | Where-Object { $_ -like "$natPrefix*" })
        Say ("{0} -> {1} stale={2}" -f $h, ($a -join ','), ($bad.Count -gt 0))
    } catch { Say ("{0} -> RESOLVE FAILED {1}" -f $h, $_.Exception.Message) }
}

Section "RESOLUTION AFTER (local resolver)"
foreach ($h in @('dc01.lab.local', 'lab.local')) {
    try {
        $a = @(Resolve-DnsName -Name $h -Type A -ErrorAction Stop | Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress })
        Say ("{0} -> {1}" -f $h, ($a -join ','))
    } catch { Say ("{0} -> RESOLVE FAILED {1}" -f $h, $_.Exception.Message) }
}

Section "VERDICT"
$final = @(Resolve-DnsName -Name 'dc01.lab.local' -Server $dcIp -Type A -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress })
$stillBad = @($final | Where-Object { $_ -like "$natPrefix*" })
Say ("dc01_final={0}" -f ($final -join ','))
Say ("RESULT={0}" -f $(if ($stillBad.Count -eq 0) { 'DNS_CLEAN' } else { 'DNS_STILL_STALE' }))

$outFile = "C:\lab\export\2C-01-dns-$hostName.txt"
$report | Set-Content -Path $outFile -Encoding UTF8
Say "WROTE $outFile"
