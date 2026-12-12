<#
h13-90-evidence.ps1  (run on CA01)
Consolidated H13 evidence: template state, CA config, revocation rows, CRL.
#>
$ErrorActionPreference='Continue'
$o = 'C:\lab\out\h13-ca.txt'
New-Item -ItemType Directory -Force 'C:\lab\out' | Out-Null
function W($s){ $s | Out-File -FilePath $o -Append -Encoding utf8 }
Remove-Item $o -ErrorAction SilentlyContinue
W "=== H13 CA01 evidence $(Get-Date -Format o) ==="
W '--- published H13 templates ---'
(& certutil -CATemplates 2>&1) | Where-Object { $_ -match 'ESC-RevCtl|ESC-NoRev|ESC-Ocsp' } | ForEach-Object { W $_ }
W '--- config values (CRL / pre-sign / partition) ---'
foreach ($k in 'Config_CRLPartition_Enabled','CRLPublicationURLs','CRLPeriod','CRLPeriodUnits','Config_PreSignCert_Enabled','PreSignCert_Enabled') {
  W "KEY $k"
  (& certutil -getreg "CA\$k" 2>&1) | Select-Object -Last 3 | ForEach-Object { W $_ }
}
W '--- revoked rows ---'
(& certutil -view -restrict "Disposition=21" /out "RequestID,SerialNumber,Disposition,RequesterName,NotBefore,NotAfter" 2>&1) | ForEach-Object { W $_ }
W '--- rows requested in this block (RequestID>=26) ---'
(& certutil -view -restrict "RequestID>=26" /out "RequestID,Disposition,RequesterName,RequestAttributes" 2>&1) | Select-Object -First 80 | ForEach-Object { W $_ }
W '--- CRL files ---'
Get-ChildItem 'C:\Windows\System32\CertSrv\CertEnroll' -Filter *.crl | ForEach-Object { W ("{0} {1} {2}" -f $_.Name,$_.Length,$_.LastWriteTime) }
W 'RESULT: H13_CA_EVIDENCE_OK'
Write-Host "wrote $o"
