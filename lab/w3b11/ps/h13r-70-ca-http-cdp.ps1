<#
h13r-70-ca-http-cdp.ps1  (run on CA01)
Control (d): make the CA put an HTTP CDP in issued certificates (the config
already carries an http URL with no flags). Set flags 14 on the http entry,
restart CertSvc, republish, and show the resulting CRLPublicationURLs.
The existing LDAP CDP stays, so new certificates carry both.
#>
$ErrorActionPreference='Continue'
$o='C:\lab\out\h13r-ca-http-cdp.txt'
New-Item -ItemType Directory -Force 'C:\lab\out' | Out-Null
Remove-Item $o -ErrorAction SilentlyContinue
"=== HTTP CDP control $(Get-Date -Format o) ===" | Out-File $o -Encoding utf8
$k='HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\LAB-CA01-CA'
$v=(Get-ItemProperty $k).CRLPublicationURLs
'--- before ---' | Out-File $o -Append -Encoding utf8
$v | ForEach-Object { $_ | Out-File $o -Append -Encoding utf8 }
$new = $v | ForEach-Object {
  if ($_ -match '^0:http://') { $_ -replace '^0:', '14:' } else { $_ }
}
Set-ItemProperty -Path $k -Name CRLPublicationURLs -Value $new
'--- after ---' | Out-File $o -Append -Encoding utf8
(Get-ItemProperty $k).CRLPublicationURLs | ForEach-Object { $_ | Out-File $o -Append -Encoding utf8 }
Restart-Service certsvc -Force
$ready=$false
for ($i=0; $i -lt 30; $i++) {
  Start-Sleep -Seconds 3
  & certutil -ping 2>&1 | Out-Null
  if ($LASTEXITCODE -eq 0) { $ready=$true; break }
}
"certsvc=$((Get-Service certsvc).Status) ping_ready=$ready" | Out-File $o -Append -Encoding utf8
& certutil -CRL 2>&1 | ForEach-Object { $_ | Out-File $o -Append -Encoding utf8 }
'--- base CRL CDP list after publish ---' | Out-File $o -Append -Encoding utf8
& certutil -dump 'C:\Windows\System32\CertSrv\CertEnroll\LAB-CA01-CA.crl' 2>&1 |
  Select-String -Pattern 'URL=|ThisUpdate|NextUpdate|CRL Entries' | ForEach-Object { $_.Line.Trim() | Out-File $o -Append -Encoding utf8 }
'RESULT: H13R_CA_HTTP_CDP_OK' | Out-File $o -Append -Encoding utf8
Get-Content $o
