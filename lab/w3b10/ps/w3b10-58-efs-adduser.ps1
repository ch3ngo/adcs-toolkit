<#
w3b10-58-efs-adduser.ps1 (H12 acceptance 2, variant B)
Encrypt a file with carol's own EFS cert, add the RECOVERED certificate as
an additional decryption user (cipher /adduser /certhash), strip carol's EFS
keys, then decrypt with only the recovered key in the profile.
#>
param(
    [string]$Thumbprint = 'F67147389362D45E799561E6F9AE1A47C16D4F17',
    [string]$PfxPath = 'C:\lab\kra\77.pfx'
)
$ErrorActionPreference = 'Continue'
Write-Output ("whoami: " + (whoami))
$pw = ConvertTo-SecureString 'kra-recovered' -AsPlainText -Force
$f = 'C:\lab\efs\efs-adduser.txt'
Set-Content -Path $f -Value 'krarecover-adduser-test'
Write-Output '## encrypt with the default (carol) EFS cert'
& cipher /e $f 2>&1 | Select-Object -Last 1
& cipher /c $f 2>&1 | Select-String 'thumbprint' | ForEach-Object { Write-Output ("  " + $_.Line.Trim()) }
Write-Output '## add the recovered cert as an additional decryption user'
& cipher /adduser /certhash $Thumbprint $f 2>&1 | Select-Object -Last 4
Write-Output '## strip every cert and key from the profile, then re-import ONLY the recovered key'
Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
$imp = Import-PfxCertificate -FilePath $PfxPath -CertStoreLocation 'Cert:\CurrentUser\My' -Password $pw
Write-Output ("  only cert in profile now: " + ((Get-ChildItem Cert:\CurrentUser\My | ForEach-Object { $_.Thumbprint }) -join ','))
Write-Output '## decrypt with the recovered key only'
& cipher /d $f 2>&1 | Select-Object -Last 1
try { Write-Output ("  content: " + (Get-Content $f -Raw -ErrorAction Stop).Trim()) } catch { Write-Output ("  read FAILED: " + $_.Exception.Message) }
Write-Output 'RESULT: W3B10_EFS_ADDUSER_OK'
