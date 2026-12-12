<#
h13r-45-dc-capi2-dump.ps1  (run on DC01)
Export the CAPI2 Operational events produced by the KDC chain builds around a
PKINIT attempt, reduced to the lines that matter (revocation, CRL, error
codes). Bounded: 60 events, 500 chars each.
#>
$ErrorActionPreference='Continue'
$o='C:\lab\out\h13r-dc-capi2.txt'
New-Item -ItemType Directory -Force 'C:\lab\out' | Out-Null
Remove-Item $o -ErrorAction SilentlyContinue
"=== CAPI2 dump $(Get-Date -Format o) ===" | Out-File $o -Encoding utf8
$ev = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CAPI2/Operational'; StartTime=(Get-Date).AddMinutes(-20)} -ErrorAction SilentlyContinue
"total events last 20 min: $($ev.Count)" | Out-File $o -Append -Encoding utf8
$ev | Group-Object Id | Sort-Object Name | ForEach-Object { "id $($_.Name): $($_.Count)" | Out-File $o -Append -Encoding utf8 }
"--- events mentioning revocation/CRL/cert serial/error ---" | Out-File $o -Append -Encoding utf8
$ev | Where-Object { $_.Message -match 'revoc|CRL|alice|680000001bb782ae|0x8009|CERT_TRUST' } |
  Select-Object -First 60 | ForEach-Object {
    $m = ($_.Message -replace "`r?`n",' ')
    if ($m.Length -gt 500) { $m = $m.Substring(0,500) }
    ("[{0}] id={1} {2}" -f $_.TimeCreated, $_.Id, $m) | Out-File $o -Append -Encoding utf8
  }
'RESULT: H13R_CAPI2_DUMP_OK' | Out-File $o -Append -Encoding utf8
Get-Content $o
