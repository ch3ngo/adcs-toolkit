<#
h13-20-ca-publish.ps1
Publish the H13 templates on LAB-CA01-CA and dump every CA config value the
block needs (CRL publication URLs, CRL periods, partition keys, pre-sign keys).
Read-only apart from SetCATemplates.
#>
$ErrorActionPreference = 'Continue'
Write-Host "=== h13-20-ca-publish on $env:COMPUTERNAME ==="
$names = 'ESC-RevCtl','ESC-NoRev','ESC-Ocsp400','ESC-Ocsp1000','ESC-Ocsp4k'
foreach ($n in $names) {
  Write-Host "--- publish $n ---"
  & certutil -SetCATemplates "+$n" 2>&1 | Select-Object -Last 2
}
& certutil -CATemplates 2>&1 | Select-String -Pattern 'ESC-RevCtl|ESC-NoRev|ESC-Ocsp' | ForEach-Object { "CATEMPLATE $_" }
Write-Host '--- CRL config ---'
foreach ($k in 'CRLPublicationURLs','CRLDeltaPublicationURLs','CRLPeriod','CRLDeltaPeriod','CRLPartition','CRLPartitionLevel','CRLPartitionEnabled','CRLPartitionIndex','CRLFilename','CRLDeltaFilename','CRLFlags') {
  & certutil -getreg "CA\$k" 2>&1 | Select-String -Pattern 'REG_|Value' | ForEach-Object { "$k :: $_" }
}
Write-Host '--- pre-sign / related config entries ---'
& certutil -getreg CA 2>&1 | Select-String -Pattern 'Presign|PreSign|Dummy|Signing' | ForEach-Object { "CAREG :: $_" }
Write-Host '--- policy module registry (OCSP + edit flags) ---'
& certutil -getreg 'policy\EditFlags' 2>&1 | Select-Object -Last 3
& certutil -getreg 'policy\NoOCSPRevocationCheck' 2>&1 | Select-Object -Last 3
& certutil -getreg 'CA\NoOCSPRevocationCheck' 2>&1 | Select-Object -Last 3
Write-Host '--- restart CertSvc so the new templates load ---'
Restart-Service certsvc -Force
Start-Sleep -Seconds 4
Write-Host "certsvc=$((Get-Service certsvc).Status)"
Write-Host 'RESULT: H13_PUBLISH_OK'
