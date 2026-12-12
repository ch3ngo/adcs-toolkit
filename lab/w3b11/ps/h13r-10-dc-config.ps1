<#
h13r-10-dc-config.ps1  (run on DC01)
H13 revocation hardening, phase A: health + read-only configuration inventory.
Dumps every KDC revocation-related registry value that actually exists, the
machine chain policy, and the three service-profile crypt32 caches.
#>
$ErrorActionPreference='Continue'
$o = 'C:\lab\out\h13r-dc-config.txt'
New-Item -ItemType Directory -Force 'C:\lab\out' | Out-Null
function W($s){ $s | Out-File -FilePath $o -Append -Encoding utf8 }
Remove-Item $o -ErrorAction SilentlyContinue

W "=== H13R DC01 config $(Get-Date -Format o) ==="
W "host=$env:COMPUTERNAME  utc=$((Get-Date).ToUniversalTime().ToString('o'))"
W "build=$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber).$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)"
W "timezone=$((Get-TimeZone).Id)"
W "w32time=$((Get-Service w32time).Status) kdc=$((Get-Service kdc).Status) ntds=$((Get-Service ntds).Status) netlogon=$((Get-Service netlogon).Status)"

W '--- HKLM\SYSTEM\CurrentControlSet\Services\Kdc : every value ---'
$k = 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc'
Get-Item $k | Select-Object -ExpandProperty Property | ForEach-Object {
    $v = (Get-ItemProperty $k).$_
    W ("KDC {0} = {1} ({2})" -f $_, $v, (Get-ItemProperty $k).PSObject.Properties[$_].TypeNameOfValue)
}
W ("KDC value count = {0}" -f (Get-Item $k | Select-Object -ExpandProperty Property).Count)
W '--- Kdc\Parameters (if any) ---'
if (Test-Path "$k\Parameters") {
    Get-Item "$k\Parameters" | Select-Object -ExpandProperty Property | ForEach-Object { W ("KDCP {0} = {1}" -f $_, (Get-ItemProperty "$k\Parameters").$_) }
} else { W 'no Kdc\Parameters key' }

W '--- chain engine policy (machine) ---'
& certutil -getreg chain\ChainCacheResyncFiletime 2>&1 | ForEach-Object { W ("CHAIN $_") }
& certutil -getreg chain\ChainRevocationCheckCacheOnly 2>&1 | ForEach-Object { W ("CHAIN $_") }
& certutil -getreg chain\ChainRevocationCheckExcludeRoot 2>&1 | ForEach-Object { W ("CHAIN $_") }

W '--- crypt32 URL caches per service profile ---'
$dirs = @(
  'C:\Windows\System32\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache',
  'C:\Windows\ServiceProfiles\NetworkService\AppData\LocalLow\Microsoft\CryptnetUrlCache',
  'C:\Windows\ServiceProfiles\LocalService\AppData\LocalLow\Microsoft\CryptnetUrlCache'
)
foreach ($d in $dirs) {
  W "CACHE $d"
  if (Test-Path $d) {
    foreach ($sub in 'Content','MetaData') {
      $p = Join-Path $d $sub
      if (Test-Path $p) {
        $f = Get-ChildItem $p -File -ErrorAction SilentlyContinue
        W ("  {0}: {1} files, newest {2}" -f $sub, $f.Count, (($f | Sort-Object LastWriteTime -Descending | Select-Object -First 1).LastWriteTime))
      } else { W "  $sub missing" }
    }
  } else { W '  missing' }
}

W '--- LDAP CDP object reachable from the DC ---'
$cfg = (Get-ADRootDSE).configurationNamingContext
$cdp = "CN=LAB-CA01-CA,CN=CA01,CN=CDP,CN=Public Key Services,CN=Services,$cfg"
try {
  $e = Get-ADObject -Identity $cdp -Properties certificateRevocationList -ErrorAction Stop
  W ("CDP object OK, cRL bytes = {0}" -f $e.certificateRevocationList.Count)
} catch { W ("CDP object FAIL: {0}" -f $_.Exception.Message) }
W '--- CA01 reachability / LDAP ---'
W ("ca01.dns = {0}" -f ((Resolve-DnsName ca01.lab.local -ErrorAction SilentlyContinue | Where-Object {$_.IPAddress}).IPAddress -join ','))
W 'RESULT: H13R_DC_CONFIG_OK'
Write-Host "wrote $o"
