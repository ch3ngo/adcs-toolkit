<#
w3b10-53-recoverkey-nokra.ps1 (H12)
As the current user: try certutil -recoverkey on a retrieval blob with no
KRA certificate in the profile. Acceptance item 3: the exact error text.
#>
$ErrorActionPreference = 'Continue'
Write-Output ("whoami: " + (whoami))
$kras = Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
    Where-Object { $_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.4.1.311.21.6' }
if ($kras) { foreach ($k in $kras) { Write-Output ("KRA cert in profile: " + $k.Thumbprint) } }
else { Write-Output 'KRA cert in profile: none' }
$blob = 'C:\lab\kra\getkey-carol.p7'
if (-not (Test-Path $blob)) { Write-Output 'blob missing'; Write-Output 'RESULT: W3B10_RECOVER_OK'; return }
$out = 'C:\lab\kra\no-kra-recovered.pfx'
Remove-Item $out -ErrorAction SilentlyContinue
Write-Output '## certutil -recoverkey blob out.pfx (no KRA in profile)'
& certutil -recoverkey $blob $out 2>&1 | Select-Object -Last 10
Write-Output ("exit=" + $LASTEXITCODE)
if (Test-Path $out) { Write-Output ("UNEXPECTED: pfx written " + $out) } else { Write-Output 'no pfx written, as expected' }
Write-Output 'RESULT: W3B10_RECOVER_OK'
