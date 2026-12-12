<#
2C-04-nat-adapter-fix.ps1
Wave 2C step 0c: stop the unplugged NAT NIC from contributing an address to
the local host record, which is the remaining reason a host answers its own
name with 10.0.0.15 (DC01, SRV01) or 169.254.0.20 (CA01).

The lab.local zone is already clean (2C-01). What is left is the Windows DNS
client returning the machine's own interface addresses for its own hostname.
Disabling the NAT adapter removes that address from the stack while keeping
the VirtualBox device defined and its cable unplugged.

Safety: only adapters that have no 10.0.0.x address are disabled. If an
extra address sits on the lab adapter, only that address is removed. Re-enable
with Enable-NetAdapter -Name <name>.

Run on DC01, CA01 and SRV01. Writes C:\lab\export\2C-04-nat-<host>.txt.
#>

$ErrorActionPreference = 'Continue'
$hostName = $env:COMPUTERNAME
$labPrefix = '10.0.0.'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
function Section { param([string]$s) Say ''; Say "=== $s ===" }
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null

Section 'HOST'
Say "host=$hostName time=$(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"

Section 'BEFORE'
Get-NetAdapter | ForEach-Object { Say ("adapter={0} index={1} status={2}" -f $_.Name, $_.ifIndex, $_.Status) }
Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { Say ("ip={0} if={1} origin={2}" -f $_.IPAddress, $_.InterfaceAlias, $_.PrefixOrigin) }

# Addresses that are not loopback and not on the lab subnet.
$extra = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notlike "$labPrefix*" -and $_.IPAddress -notlike '127.*' })
Say ("extra_addresses={0}" -f $extra.Count)

$acted = New-Object System.Collections.Generic.List[string]
foreach ($ip in $extra) {
    $idx = $ip.InterfaceIndex
    $adapter = Get-NetAdapter -InterfaceIndex $idx -ErrorAction SilentlyContinue
    if (-not $adapter) { continue }
    $labOnSame = @(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -like "$labPrefix*" })

    if ($labOnSame.Count -gt 0) {
        # Extra address on the lab adapter: remove only that address.
        try {
            Remove-NetIPAddress -IPAddress $ip.IPAddress -Confirm:$false -ErrorAction Stop
            Say ("removed_extra_ip={0} from {1}" -f $ip.IPAddress, $adapter.Name)
            $acted.Add("removed ip $($ip.IPAddress) on $($adapter.Name)")
        } catch { Say ("remove_ip_failed {0}: {1}" -f $ip.IPAddress, $_.Exception.Message) }
    } else {
        # Dedicated NAT/APIPA adapter: disable it entirely.
        if ($adapter.Status -ne 'Disabled') {
            try {
                Disable-NetAdapter -Name $adapter.Name -Confirm:$false -ErrorAction Stop
                Say ("disabled_adapter={0} (was {1}, held {2})" -f $adapter.Name, $adapter.Status, $ip.IPAddress)
                $acted.Add("disabled adapter $($adapter.Name) holding $($ip.IPAddress)")
            } catch { Say ("disable_failed {0}: {1}" -f $adapter.Name, $_.Exception.Message) }
        } else { Say ("adapter_already_disabled={0}" -f $adapter.Name) }
    }
}

Section 'AFTER ADAPTERS'
Get-NetAdapter | ForEach-Object { Say ("adapter={0} index={1} status={2}" -f $_.Name, $_.ifIndex, $_.Status) }
Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { Say ("ip={0} if={1}" -f $_.IPAddress, $_.InterfaceAlias) }

Section 'RESOLUTION AFTER'
Clear-DnsClientCache
& ipconfig /flushdns 2>&1 | Out-Null
$allClean = $true
foreach ($h in @('dc01.lab.local', 'ca01.lab.local', 'srv01.lab.local', 'lab.local')) {
    try {
        $server = @(Resolve-DnsName -Name $h -Server '10.0.0.10' -Type A -DnsOnly -ErrorAction Stop |
            Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress })
        $local = @(Resolve-DnsName -Name $h -Type A -ErrorAction Stop |
            Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress })
        $bad = @(@($server + $local) | Where-Object { $_ -like '10.0.3.*' -or $_ -like '169.254.*' } | Select-Object -Unique)
        if ($bad.Count -gt 0) { $allClean = $false }
        Say ("{0} server={1} local={2} stale={3}" -f $h, ($server -join ','), ($local -join ','), ($bad -join ','))
    } catch { $allClean = $false; Say ("{0} -> RESOLVE FAILED {1}" -f $h, $_.Exception.Message) }
}

Section 'VERDICT'
Say ("acted={0}" -f ($(if ($acted.Count) { $acted -join '; ' } else { 'none' })))
Say ("RESULT={0}" -f $(if ($allClean) { 'DNS_CLEAN' } else { 'DNS_STILL_STALE' }))

$outFile = "C:\lab\export\2C-04-nat-$hostName.txt"
$report | Set-Content -Path $outFile -Encoding UTF8
Say "WROTE $outFile"
