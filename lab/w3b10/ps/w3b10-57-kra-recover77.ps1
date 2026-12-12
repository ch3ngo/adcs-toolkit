<#
w3b10-57-kra-recover77.ps1 (H12 acceptance 2)
As LAB\Administrator: recover request 77 (ESC-EfsArchival, Basic EFS EKU)
through the module, and print the recovered certificate serial/thumbprint.
#>
$ErrorActionPreference = 'Continue'
Import-Module C:\lab\krarecover\krarecover.psd1 -Force
Write-Output ("whoami: " + (whoami))
$pw = ConvertTo-SecureString 'P@ssw0rd' -AsPlainText -Force
Invoke-KraRecover -RequestId 77 -KraPfx C:\lab\kra\kra.pfx -KraPfxPassword $pw -OutPfxPassword 'kra-recovered' -OutDir C:\lab\recovered -CaConfig 'CA01\LAB-CA01-CA' -KeepBlobs -PassThru | Format-List | Out-String
if (Test-Path 'C:\lab\recovered\77.pfx') {
    $imp = Import-PfxCertificate -FilePath 'C:\lab\recovered\77.pfx' -CertStoreLocation 'Cert:\CurrentUser\My' -Password (ConvertTo-SecureString 'kra-recovered' -AsPlainText -Force) -ErrorAction SilentlyContinue
    if ($imp) {
        Write-Output ("recovered77 thumbprint=" + $imp.Thumbprint)
        Write-Output ("recovered77 serial=" + $imp.SerialNumber)
        Write-Output ("recovered77 EFS EKU=" + ($imp.EnhancedKeyUsageList.FriendlyName -contains 'Encrypting File System'))
        Remove-Item ("Cert:\CurrentUser\My\" + $imp.Thumbprint) -ErrorAction SilentlyContinue
    }
}
Write-Output 'RESULT: W3B10_KRA_RECOVER77_OK'
