# W3B9-h1-dc-trust.ps1 - H1 trust-gate measurement on DC01 (block 9)
# Stages: (A) nothing installed, (B) H1 cert in local Intermediate CA store,
# (C) H1 cert in local enterprise NTAuth store. Prints the chain verdict and
# the NTAuth store contents at each stage.
$ErrorActionPreference = 'Continue'
$h1 = 'C:\lab\alice-h1.pem'
$leaf = 'C:\lab\forged-h1.pem'

function Show-NTAuth {
    $c = (certutil -store -enterprise NTAuth 2>&1 | Select-String -Pattern '^Certificate\[').Count
    "NTAuth cert count: $c"
}

"########## STAGE A: nothing installed ##########"
Show-NTAuth
"--- certutil -verify (leaf, no issuer installed) ---"
certutil -verify -urlfetch $leaf 2>&1 | Select-String -Pattern 'Issuer:|Subject:| revocation|revocation|Error|error|chain|Chain|valid|Valid|CN=' | Select-Object -First 20

"########## STAGE B: H1 cert as local Intermediate CA ##########"
certutil -addstore -f CA $h1 2>&1
Show-NTAuth
"--- certutil -verify (leaf, CA store) ---"
certutil -verify -urlfetch $leaf 2>&1 | Select-String -Pattern 'Issuer:|Subject:|revocation|Error|error|chain|Chain|valid|Valid' | Select-Object -First 20
"--- chain build ---"
certutil -verify -urlfetch $leaf 2>&1 | Select-String -Pattern 'Cert\[|Subject|Issuer' | Select-Object -First 12

"########## STAGE C: H1 cert in local enterprise NTAuth ##########"
certutil -addstore -f -enterprise NTAuth $h1 2>&1
Show-NTAuth
"--- certutil -verify (leaf, NTAuth) ---"
certutil -verify -urlfetch $leaf 2>&1 | Select-String -Pattern 'revocation|Error|error|chain|valid|Valid' | Select-Object -First 20
"########## DONE ##########"
