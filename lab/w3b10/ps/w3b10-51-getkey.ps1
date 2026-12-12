<#
w3b10-51-getkey.ps1 (H12)
As the current user: role evidence (whoami /groups), KRA cert presence, then
certutil -getkey twice for the archived request 16:
  1. bare request ID (documents the 0x80070103 token quirk on Server 2022)
  2. by certificate serial (the real role test)
#>
param(
    [int]$RequestId = 16,
    [string]$Serial = '6800000010110ae62569b95087000000000010'
)
$ErrorActionPreference = 'Continue'
Write-Output ("whoami: " + (whoami))
$kras = Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
    Where-Object { $_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.4.1.311.21.6' }
if ($kras) { foreach ($k in $kras) { Write-Output ("KRA cert in profile: " + $k.Thumbprint) } }
else { Write-Output 'KRA cert in profile: none' }
Write-Output "## certutil -getkey $RequestId (bare request ID)"
& certutil -config 'CA01\LAB-CA01-CA' -getkey $RequestId 2>&1 | Select-Object -Last 4
Write-Output ("exit=" + $LASTEXITCODE)
$outp = "C:\lab\kra\getkey-$env:USERNAME.p7"
Remove-Item $outp -ErrorAction SilentlyContinue
Write-Output "## certutil -getkey <serial>"
& certutil -config 'CA01\LAB-CA01-CA' -getkey $Serial $outp 2>&1 | Select-Object -Last 4
Write-Output ("exit=" + $LASTEXITCODE)
if (Test-Path $outp) { Write-Output ("blob written: " + $outp + " len=" + (Get-Item $outp).Length) }
Write-Output 'RESULT: W3B10_GETKEY_OK'
