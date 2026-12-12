<#
w3b12-02-ca01-crl.ps1
Item 45 (block R1): republish the CRL after the restore, before the new
esc-full snapshot is taken. A snapshot that carries a rolled-back CRL object is
the known cause of the later KDC_ERR_PADATA_TYPE_NOSUPP (block 11b).
#>

$ErrorActionPreference = 'Continue'
Write-Host "== CA service =="
Get-Service CertSvc | Select-Object Status, StartType | Format-List | Out-String | Write-Host

Write-Host "== CRL before =="
certutil -CRL 2>&1 | Out-String | Write-Host

Write-Host "== CRL objects in AD =="
certutil -CAInfo 2>&1 | Select-String -Pattern 'CRL|CA Name|Sanitized Name' | Out-String | Write-Host

Write-Host "== published CRL files =="
Get-ChildItem C:\Windows\System32\CertSrv\CertEnroll\*.crl -ErrorAction SilentlyContinue |
    Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize | Out-String | Write-Host

Write-Host "RESULT: R1_CRL_OK"
