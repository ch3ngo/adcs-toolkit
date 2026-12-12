# W3B9-h1-dc-trust2.ps1 - H1 second stage: usable subordinate CA (KU certSign)
# Measures whether the H1 CA cert now validates, with and without a trust
# anchor on the DC.
$ErrorActionPreference = 'Continue'
$h1   = 'C:\lab\alice-h1-ku.pem'
$leaf = 'C:\lab\forged-h1-ku.pem'

function ChainSummary {
    param($f)
    $out = certutil -verify -urlfetch $f 2>&1
    $out | Select-String -Pattern 'dwErrorStatus|CERT_TRUST_IS_|certificate is valid|Certificate is valid|CERT_CHAIN_POLICY' | Select-Object -First 12
}

"########## STAGE 1: chain only (H1 CA in local Intermediate store, no NTAuth) ##########"
certutil -addstore -f CA $h1 2>&1 | Select-Object -Last 1
ChainSummary $leaf
"--- full chain element list ---"
certutil -verify -urlfetch $leaf 2>&1 | Select-String -Pattern 'Subject:|Issuer:' | Select-Object -First 8

"########## STAGE 2: add H1 CA to local enterprise NTAuth ##########"
certutil -addstore -f -enterprise NTAuth $h1 2>&1 | Select-Object -Last 1
"certutil -store -enterprise NTAuth:"
certutil -store -enterprise NTAuth 2>&1 | Select-String -Pattern 'Subject:|NotAfter' | Select-Object -First 10
ChainSummary $leaf
"########## DONE ##########"
