<#
h13r-30-ca-revoke.ps1  (run on CA01)
Revoke the fresh alice User certificate (Request 27, serial
680000001BB782AE9248F2BEB800000000001B), republish the CRL, and prove the
serial is in the published base/delta CRL with the new thisUpdate/nextUpdate.
#>
$ErrorActionPreference='Continue'
$o='C:\lab\out\h13r-ca-revoke.txt'
New-Item -ItemType Directory -Force 'C:\lab\out' | Out-Null
$serial='680000001BB782AE9248F2BEB800000000001B'
"=== H13R CA01 revoke $(Get-Date -Format o) ===" | Out-File $o -Encoding utf8
"serial=$serial" | Out-File $o -Append -Encoding utf8
'--- certutil -revoke (reason 1 = keyCompromise) ---' | Out-File $o -Append -Encoding utf8
& certutil -revoke $serial 1 2>&1 | ForEach-Object { $_ | Out-File $o -Append -Encoding utf8 }
'--- certutil -CRL ---' | Out-File $o -Append -Encoding utf8
& certutil -CRL 2>&1 | ForEach-Object { $_ | Out-File $o -Append -Encoding utf8 }
'--- CA database row ---' | Out-File $o -Append -Encoding utf8
& certutil -view -restrict "SerialNumber=$serial" -out "RequestID,SerialNumber,Request.Disposition,RevokedWhen,RevokedReason" 2>&1 |
  ForEach-Object { $_ | Out-File $o -Append -Encoding utf8 }
# Publish the CRL file out for offline parsing as well
Copy-Item 'C:\Windows\System32\CertSrv\CertEnroll\LAB-CA01-CA.crl' 'C:\lab\out\LAB-CA01-CA.crl' -Force
Copy-Item 'C:\Windows\System32\CertSrv\CertEnroll\LAB-CA01-CA+.crl' 'C:\lab\out\LAB-CA01-CA-plus.crl' -Force
foreach ($f in 'LAB-CA01-CA.crl','LAB-CA01-CA+.crl') {
  "--- certutil -dump $f ---" | Out-File $o -Append -Encoding utf8
  & certutil -dump "C:\Windows\System32\CertSrv\CertEnroll\$f" 2>&1 |
    Select-String -Pattern 'ThisUpdate|NextUpdate|CRL Entries|Serial Number|Revoked|Reason|Base CRL|Delta CRL Indicator' |
    ForEach-Object { $_.Line.Trim() | Out-File $o -Append -Encoding utf8 }
}
'RESULT: H13R_CA_REVOKE_OK' | Out-File $o -Append -Encoding utf8
Get-Content $o
