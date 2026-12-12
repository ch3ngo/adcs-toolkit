<#
h13r-31-ca-revoke-param.ps1  (run on CA01)
Revoke an arbitrary serial (reason 1) and republish, then dump the CRL entries
and thisUpdate/nextUpdate. Used for the clean cache-window reproduction.
#>
param([Parameter(Mandatory=$true)][string]$Serial, [string]$Tag='x')
$ErrorActionPreference='Continue'
$o="C:\lab\out\h13r-ca-revoke-$Tag.txt"
New-Item -ItemType Directory -Force 'C:\lab\out' | Out-Null
"=== H13R CA01 revoke $Tag $(Get-Date -Format o) ===" | Out-File $o -Encoding utf8
"serial=$Serial" | Out-File $o -Append -Encoding utf8
'--- certutil -revoke ---' | Out-File $o -Append -Encoding utf8
& certutil -revoke $Serial 1 2>&1 | ForEach-Object { $_ | Out-File $o -Append -Encoding utf8 }
'--- certutil -CRL ---' | Out-File $o -Append -Encoding utf8
& certutil -CRL 2>&1 | ForEach-Object { $_ | Out-File $o -Append -Encoding utf8 }
'--- CA row ---' | Out-File $o -Append -Encoding utf8
& certutil -view -restrict "SerialNumber=$Serial" -out "RequestID,SerialNumber,Request.Disposition,RevokedWhen" 2>&1 |
  ForEach-Object { $_ | Out-File $o -Append -Encoding utf8 }
foreach ($f in 'LAB-CA01-CA.crl','LAB-CA01-CA+.crl') {
  "--- certutil -dump $f ---" | Out-File $o -Append -Encoding utf8
  & certutil -dump "C:\Windows\System32\CertSrv\CertEnroll\$f" 2>&1 |
    Select-String -Pattern 'ThisUpdate|NextUpdate|CRL Entries|Serial Number|CRL Reason|Base CRL|Delta CRL Indicator' |
    ForEach-Object { $_.Line.Trim() | Out-File $o -Append -Encoding utf8 }
}
"RESULT: H13R_CA_REVOKE_${Tag}_OK" | Out-File $o -Append -Encoding utf8
Get-Content $o
