<#
w3b10-11-ca-requests.ps1
Dump CA database rows for a RequestID range. Read-only, CA01, local admin.
Column names are the certutil short names (see certutil -v -view -?).
#>
param([int]$From = 20, [int]$To = 40)
$ErrorActionPreference = 'Continue'
$CAName = 'LAB-CA01-CA'
$cols = 'RequestId,RequesterName,CommonName,SubmittedWhen,Disposition,StatusCode,CertificateTemplate,SerialNumber,KeyRecoveryHashes,RequestFlags,RequestType'
& certutil -config "CA01\$CAName" -view -restrict "RequestId>=$From,RequestId<=$To" -out $cols csv 2>&1
Write-Output 'RESULT: W3B10_REQ_OK'
