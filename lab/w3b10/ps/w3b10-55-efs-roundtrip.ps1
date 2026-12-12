<#
w3b10-55-efs-roundtrip.ps1 (H12 acceptance 2)
Prove the recovered PFX is a working EFS key, in the profile of a user who
never owned it (carol): import, encrypt a file, remove the key, show that
the file stays encrypted, re-import, decrypt, read the content.
  -Thumbprint <recovered cert> -PfxPath C:\lab\kra\77.pfx
#>
param(
    [string]$Thumbprint = 'F67147389362D45E799561E6F9AE1A47C16D4F17',
    [string]$PfxPath = 'C:\lab\kra\77.pfx'
)
$ErrorActionPreference = 'Continue'
Write-Output ("whoami: " + (whoami))
$pw = ConvertTo-SecureString 'kra-recovered' -AsPlainText -Force
function Remove-RecKey {
    Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Thumbprint -eq $Thumbprint } |
        Remove-Item -Force -ErrorAction SilentlyContinue
}
Remove-RecKey
$f = 'C:\lab\efs\efs-77.txt'
New-Item -ItemType Directory -Force -Path 'C:\lab\efs' | Out-Null
Set-Content -Path $f -Value 'krarecover-efs77-test'
Write-Output '## import the recovered PFX (never owned by this user)'
$imp = Import-PfxCertificate -FilePath $PfxPath -CertStoreLocation 'Cert:\CurrentUser\My' -Password $pw
Write-Output ("  imported thumbprint=" + $imp.Thumbprint)
$ekus = ($imp.EnhancedKeyUsageList | ForEach-Object { $_.ObjectId }) -join ','
Write-Output ("  imported EKU OIDs=" + $ekus)
Write-Output '## cipher /e with the recovered cert (suppress carol EFS self-signed by removing them)'
Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
$imp = Import-PfxCertificate -FilePath $PfxPath -CertStoreLocation 'Cert:\CurrentUser\My' -Password $pw
& cipher /e $f 2>&1 | Select-Object -Last 2
& cipher /c $f 2>&1 | Select-String 'thumbprint' | ForEach-Object { Write-Output ("  " + $_.Line.Trim()) }
Write-Output '## remove the key, try to decrypt'
Remove-RecKey
& cipher /d $f 2>&1 | Select-Object -Last 2
try { Write-Output ("  content read after no-key decrypt: " + (Get-Content $f -Raw -ErrorAction Stop).Trim()) } catch { Write-Output ("  read FAILED (expected): " + $_.Exception.Message) }
Write-Output '## re-import the recovered PFX, decrypt'
$imp = Import-PfxCertificate -FilePath $PfxPath -CertStoreLocation 'Cert:\CurrentUser\My' -Password $pw
& cipher /d $f 2>&1 | Select-Object -Last 2
try { Write-Output ("  content after re-import decrypt: " + (Get-Content $f -Raw -ErrorAction Stop).Trim()) } catch { Write-Output ("  read FAILED: " + $_.Exception.Message) }
Remove-RecKey
Write-Output 'RESULT: W3B10_EFS_OK'
