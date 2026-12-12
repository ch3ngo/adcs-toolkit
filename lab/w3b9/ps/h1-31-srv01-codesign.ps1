# h1-31-srv01-codesign.ps1 - code-sign a script with a leaf issued by the H1 CA
# and check Authenticode + the AllSigned execution policy on SRV01.
#   -Pfx C:\lab\cs.pfx -PfxPass P@ssw0rd
param([string]$Pfx = 'C:\lab\cs.pfx', [string]$PfxPass = 'P@ssw0rd')
$ErrorActionPreference = 'Continue'
try {
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($Pfx, $PfxPass)
    "loaded=$($cert.Subject) thumb=$($cert.Thumbprint) haskey=$($cert.HasPrivateKey)"
} catch { "LOAD_FAIL $($_.Exception.Message)"; '~DONE'; return }
$s = 'C:\lab\h1-signed.ps1'
Set-Content -Path $s -Value 'Write-Output "H1_SIGNED_RAN"' -Encoding ASCII
try { $sig = Set-AuthenticodeSignature -FilePath $s -Certificate $cert; "sig_status=$($sig.Status) $($sig.StatusMessage)" } catch { "SIGN_FAIL $($_.Exception.Message)" }
"=== Get-AuthenticodeSignature ==="
$v = Get-AuthenticodeSignature -FilePath $s
"Status=$($v.Status)"
"StatusMessage=$($v.StatusMessage)"
"Signer=$($v.SignerCertificate.Subject)"
$ch = New-Object Security.Cryptography.X509Certificates.X509Chain
$ch.ChainPolicy.RevocationMode = 'NoCheck'
"chain_ok=$($ch.Build($v.SignerCertificate))"
foreach ($e in $ch.ChainElements) { "  element=$($e.Certificate.Subject)" }
"=== AllSigned run of the signed script ==="
& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy AllSigned -File $s 2>&1 | ForEach-Object { "$_" }
"exit_signed=$LASTEXITCODE"
"=== AllSigned run of an unsigned script (negative control) ==="
$u = 'C:\lab\h1-unsigned.ps1'
Set-Content -Path $u -Value 'Write-Output "UNSIGNED_RAN"' -Encoding ASCII
& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy AllSigned -File $u 2>&1 | ForEach-Object { "$_" }
"exit_unsigned=$LASTEXITCODE"
'~DONE'
