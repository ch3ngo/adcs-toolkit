<#
h13r-10-ca-config.ps1  (run on CA01)
H13 revocation hardening, phase A: health, CRL schedule/URLs, publish one CRL and
dump its thisUpdate/nextUpdate plus the revoked-serial count.
#>
$ErrorActionPreference='Continue'
$o = 'C:\lab\out\h13r-ca-config.txt'
New-Item -ItemType Directory -Force 'C:\lab\out' | Out-Null
function W($s){ $s | Out-File -FilePath $o -Append -Encoding utf8 }
Remove-Item $o -ErrorAction SilentlyContinue

W "=== H13R CA01 config $(Get-Date -Format o) ==="
W "host=$env:COMPUTERNAME  utc=$((Get-Date).ToUniversalTime().ToString('o'))"
W "certsvc=$((Get-Service certsvc).Status) w3svc=$((Get-Service w3svc).Status) timezone=$((Get-TimeZone).Id)"
W '--- CRL configuration (values that exist) ---'
foreach ($k in 'CRLPeriod','CRLPeriodUnits','CRLDeltaPeriod','CRLDeltaPeriodUnits','CRLPublicationURLs','CRLDeltaPublicationURLs','CRLFlags','CRLFilename','CRLDeltaFilename','CRLPartitionLevel') {
  & certutil -getreg "CA\$k" 2>&1 | ForEach-Object { W ("CA {0} :: {1}" -f $k, $_.Trim()) }
}
W '--- publish and dump ---'
& certutil -CRL 2>&1 | ForEach-Object { W ("CRL $_") }
$dir = 'C:\Windows\System32\CertSrv\CertEnroll'
Get-ChildItem $dir -Filter '*.crl' | ForEach-Object { W ("FILE {0} {1} bytes {2}" -f $_.Name, $_.Length, $_.LastWriteTime) }
foreach ($f in Get-ChildItem $dir -Filter '*.crl') {
  W ("--- certutil -dump {0} ---" -f $f.Name)
  & certutil -dump $f.FullName 2>&1 | Select-String -Pattern 'ThisUpdate|NextUpdate|CRL Entries|Serial Number|Revoked|Delta|CRL Reason|Effective|Next CRL|Signature' | ForEach-Object { W ("DUMP " + $_.Line.Trim()) }
}
W '--- CA database dispositions ---'
& certutil -view -restrict "Disposition=21" -out "RequestID,SerialNumber,Request.Disposition" 2>&1 | Select-String -Pattern 'Request ID|Serial|Disposition|Rows|Row' | ForEach-Object { W ("DB " + $_.Line.Trim()) }
W 'RESULT: H13R_CA_CONFIG_OK'
Write-Host "wrote $o"
