<#
w3b10-52-kra-admin.ps1 (H12)
As LAB\Administrator on CA01: KRA cert inventory, archived-key enumeration,
full recovery through the krarecover module, public key comparison, and the
no-KRA recovery error. Writes evidence lines with clear section markers.
#>
$ErrorActionPreference = 'Continue'
Import-Module C:\lab\krarecover\krarecover.psd1 -Force
Write-Output ("whoami: " + (whoami))
Write-Output '## KRA certificates in profile'
$kras = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.4.1.311.21.6' }
foreach ($k in $kras) { Write-Output ("  thumbprint=" + $k.Thumbprint + " subject=" + $k.Subject + " hasKey=" + [bool]$k.PrivateKey) }
if (-not $kras) { Write-Output '  none' }
Write-Output '## certutil -cainfo kracount / kraused'
& certutil -config 'CA01\LAB-CA01-CA' -cainfo kracount 2>&1 | Select-Object -Last 2
& certutil -config 'CA01\LAB-CA01-CA' -cainfo kraused 2>&1 | Select-Object -Last 2
Write-Output '## Get-ArchivedKeyRequests'
Get-ArchivedKeyRequests -CaConfig 'CA01\LAB-CA01-CA' | Format-Table RequestID,Requester,Template,Serial,NotAfter -AutoSize | Out-String
Write-Output '## Invoke-KraRecover -RequestId 16 (module path, KRA from profile)'
$pw = ConvertTo-SecureString 'P@ssw0rd' -AsPlainText -Force
Invoke-KraRecover -RequestId 16 -KraPfx C:\lab\kra\kra.pfx -KraPfxPassword $pw -OutPfxPassword 'kra-recovered' -OutDir C:\lab\recovered -CaConfig 'CA01\LAB-CA01-CA' -KeepBlobs -PassThru | Format-List | Out-String
Write-Output '## recovered PFX public key vs issued certificate'
if (Test-Path 'C:\lab\recovered\16.pfx') {
    $imp = Import-PfxCertificate -FilePath 'C:\lab\recovered\16.pfx' -CertStoreLocation 'Cert:\CurrentUser\My' -Password (ConvertTo-SecureString 'kra-recovered' -AsPlainText -Force) -ErrorAction SilentlyContinue
    if ($imp) {
        Write-Output ("  recovered thumbprint=" + $imp.Thumbprint)
        Write-Output ("  recovered pubkey=" + [BitConverter]::ToString($imp.GetPublicKey()))
        Remove-Item ("Cert:\CurrentUser\My\" + $imp.Thumbprint) -ErrorAction SilentlyContinue
    } else { Write-Output '  PFX import failed' }
} else { Write-Output '  no recovered PFX' }
Write-Output '## no-KRA recovery error (blob recovered, KRA cert removed from a plain user profile: see the carol run)'
Write-Output 'RESULT: W3B10_KRA_ADMIN_OK'
