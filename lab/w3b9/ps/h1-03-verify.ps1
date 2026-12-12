# h1-03-verify.ps1 - chain-verify a forged leaf on DC01 against the enterprise
# root, with the H1 CA installed in the DC local CA (intermediate) store.
#   -Leaf C:\lab\leaf.cer -Ca C:\lab\h1ca.cer
param([string]$Leaf, [string]$Ca)
$ErrorActionPreference = 'Continue'
"=== add the H1 CA to the local CA (intermediate) store ==="
& certutil -addstore -f CA $Ca 2>&1 | Select-Object -Last 1
"=== certutil -verify -urlfetch $Leaf ==="
& certutil -verify -urlfetch $Leaf 2>&1
"=== certutil -verify (no urlfetch) ==="
& certutil -verify $Leaf 2>&1
"=== chain build (CertGetCertificateChain via X509Chain) ==="
$c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($Leaf)
$ch = New-Object System.Security.Cryptography.X509Certificates.X509Chain
$ch.ChainPolicy.RevocationMode = 'NoCheck'
$ok = $ch.Build($c)
"chain_ok=$ok"
foreach ($e in $ch.ChainElements) { "element=$($e.Certificate.Subject) status=$($e.ChainElementStatus | ForEach-Object { $_.Status })" }
"chain_status=$($ch.ChainStatus | ForEach-Object { "$($_.Status):$($_.StatusInformation)" })"
'~DONE'
