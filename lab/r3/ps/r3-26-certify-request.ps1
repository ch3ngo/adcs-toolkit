<#
r3-26-certify-request.ps1
R3 item 17: run Certify 2.0 as LAB\alice against the lab CA and keep the raw
output. Executed through lab/w3e/run-as-user.sh (run-as-alice.ps1).
#>
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path 'C:\lab\r3' | Out-Null
$sid = 'S-1-5-21-1111111111-2222222222-3333333333-500'
& C:\tools\Certify.exe request --ca CA01.lab.local\LAB-CA01-CA --template ESC1-SAN `
    --upn administrator@lab.local --sid $sid --out-file C:\lab\r3\certify-17.txt --quiet 2>&1 |
    Out-File C:\lab\r3\certify-17-console.txt -Encoding UTF8
'EXIT=' + $LASTEXITCODE | Add-Content C:\lab\r3\certify-17-console.txt
Write-Host 'CERTIFY_REQUEST_DONE'
