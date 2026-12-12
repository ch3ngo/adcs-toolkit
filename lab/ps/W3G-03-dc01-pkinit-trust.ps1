$ErrorActionPreference='Continue'
$boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime
Write-Host '--- System events mentioning revocation/certificate since boot ---'
Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=$boot} -ErrorAction SilentlyContinue |
  Where-Object { $_.Id -eq 21 -or $_.Id -eq 19 -or $_.Message -match 'revocation|certificate' } |
  Select-Object -First 12 | ForEach-Object { "[{0}] src={1} id={2}`n{3}" -f $_.TimeCreated,$_.ProviderName,$_.Id,($_.Message -replace "`r?`n",' ') }
Write-Host ''
Write-Host '--- LocalMachine\Root with LAB-CA01-CA ---'
Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Subject -like '*LAB-CA01-CA*' } | ForEach-Object { "root thumb=$($_.Thumbprint) notAfter=$($_.NotAfter)" }
Write-Host '--- LocalMachine\CA store ---'
Get-ChildItem Cert:\LocalMachine\CA | Where-Object { $_.Subject -like '*LAB-CA01-CA*' } | ForEach-Object { "CAstore thumb=$($_.Thumbprint) notAfter=$($_.NotAfter)" }
Write-Host '--- NTAuth store ---'
& certutil -viewstore -enterprise NTAuth 2>&1 | Select-String -Pattern 'Subject:|NotAfter|Certificate\[|ESC-CA01'
Write-Host '--- CRL in AD (DC view) ---'
& certutil -URL 'ldap:///CN=LAB-CA01-CA,CN=CA01,CN=Certification Authorities,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local?certificateRevocationList?base?objectClass=cRLDistributionPoint' 2>&1 | Select-Object -Last 8
Write-Host '--- CA cert in DC store chain check ---'
$ca = Get-ChildItem Cert:\LocalMachine\Root, Cert:\LocalMachine\CA | Where-Object { $_.Subject -like '*LAB-CA01-CA*' } | Select-Object -First 1
if ($ca) { $ch=[System.Security.Cryptography.X509Certificates.X509Chain]::new(); $ch.ChainPolicy.RevocationMode='Online'; $ok=$ch.Build($ca); Write-Host "chain online=$ok"; $ch.ChainStatus | ForEach-Object { "  $($_.Status) $($_.StatusInformation)" } }
Write-Host '~TRUST_DONE'
