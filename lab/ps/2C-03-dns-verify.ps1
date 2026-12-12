<#
2C-03-dns-verify.ps1
Wave 2C DNS verification. Read-only. Flushes the local resolver cache and
checks that every lab name resolves only to its 10.0.0.x address, both
through the DC (10.0.0.10) and through this host's configured resolver.

Run on DC01, CA01 and SRV01. Writes C:\lab\export\2C-03-dns-verify-<host>.txt.
#>

$ErrorActionPreference = 'Continue'
$hostName = $env:COMPUTERNAME
$dcIp = '10.0.0.10'
$badPrefix = '10.0.3.'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null

Say "host=$hostName time=$(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
Clear-DnsClientCache
& ipconfig /flushdns 2>&1 | Out-Null

Say ''
Say '== via DNS server 10.0.0.10 =='
$allClean = $true
foreach ($h in @('dc01.lab.local', 'ca01.lab.local', 'srv01.lab.local', 'lab.local')) {
    try {
        $a = @(Resolve-DnsName -Name $h -Server $dcIp -Type A -DnsOnly -ErrorAction Stop |
            Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress })
        $bad = @($a | Where-Object { $_ -like "$badPrefix*" })
        if ($bad.Count -gt 0) { $allClean = $false }
        Say ("{0} -> {1} stale={2}" -f $h, ($a -join ','), ($bad.Count -gt 0))
    } catch { $allClean = $false; Say ("{0} -> RESOLVE FAILED {1}" -f $h, $_.Exception.Message) }
}

Say ''
Say '== via local resolver =='
foreach ($h in @('dc01.lab.local', 'ca01.lab.local', 'srv01.lab.local', 'lab.local')) {
    try {
        $a = @(Resolve-DnsName -Name $h -Type A -ErrorAction Stop | Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress })
        $bad = @($a | Where-Object { $_ -like "$badPrefix*" })
        if ($bad.Count -gt 0) { $allClean = $false }
        Say ("{0} -> {1} stale={2}" -f $h, ($a -join ','), ($bad.Count -gt 0))
    } catch { $allClean = $false; Say ("{0} -> RESOLVE FAILED {1}" -f $h, $_.Exception.Message) }
}

Say ''
Say '== nslookup direct to the DC =='
$ns = (& nslookup dc01.lab.local $dcIp 2>&1 | Out-String)
Say $ns.Trim()
if ($ns -match $badPrefix) { $allClean = $false }

Say ''
Say ("RESULT={0}" -f $(if ($allClean) { 'DNS_CLEAN' } else { 'DNS_STILL_STALE' }))

$outFile = "C:\lab\export\2C-03-dns-verify-$hostName.txt"
$report | Set-Content -Path $outFile -Encoding UTF8
Say "WROTE $outFile"
