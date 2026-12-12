# h1-20-verify.ps1 - PKINIT control: verify a forged leaf on DC01 exactly as
# the KDC will (chain via AIA/CDP over HTTP, no local CA store), then add the
# issuer to the local enterprise NTAuth, restart the KDC and dump the store.
#   -Leaf C:\lab\leaf.cer -Ca C:\lab\ca.cer [-Add]
param([string]$Leaf, [string]$Ca, [switch]$Add)
$ErrorActionPreference = 'Continue'
"=== certutil -verify -urlfetch (issuer NOT in any local store) ==="
& certutil -verify -urlfetch $Leaf 2>&1 | Select-String -Pattern 'ERROR|dwErrorStatus|Element|Issuer:|Subject:|CertUtil|Revocation|chain|Chain' | ForEach-Object { $_.Line }
"=== certutil -verify (chain build only) ==="
& certutil -verify $Leaf 2>&1 | Select-String -Pattern 'ERROR|dwErrorStatus|Element|Issuer:|Subject:|CertUtil|Revocation|chain|Chain' | ForEach-Object { $_.Line }
if ($Add) {
    "=== add the issuer to the local enterprise NTAuth ==="
    & certutil -addstore -f -enterprise NTAuth $Ca 2>&1 | Select-Object -Last 1
    "--- NTAuth store ---"
    & certutil -store -enterprise NTAuth 2>&1 | Select-String -Pattern 'Subject:|NotAfter:|Cert Hash\(sha1\):' | ForEach-Object { $_.Line.Trim() }
    "--- registry subkeys ---"
    (Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuth\Certificates' -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName }) -join "`n"
    "=== restart KDC ==="
    Restart-Service kdc -Force; Start-Sleep -Seconds 4
    "kdc=$((Get-Service kdc).Status)"
}
'~DONE'
