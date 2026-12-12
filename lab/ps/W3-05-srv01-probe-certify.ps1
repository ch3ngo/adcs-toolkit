<#
W3-05-srv01-probe-certify.ps1
Wave 3 probe: what Certify 2.0 prints on this build when alice requests the
ESC1 template. Read-only apart from the certificate request itself.
#>

param(
    [string]$Mac,
    [string]$Template = 'ESC1-SAN',
    [string]$UserName = 'LAB\alice',
    [string]$Password = 'P@ssw0rd-alice'
)

$ErrorActionPreference = 'Continue'
$work = 'C:\lab\w3'
New-Item -ItemType Directory -Force -Path $work | Out-Null

$sid = 'S-1-5-21-1111111111-2222222222-3333333333-500'
$runner = @"
`$ErrorActionPreference = 'Continue'
& C:\tools\Certify.exe request --ca CA01.lab.local\LAB-CA01-CA --template $Template --upn administrator@lab.local --sid $sid --out-file $work\certify-raw.txt --quiet
Get-Content $work\certify-raw.txt -Raw | Set-Content $work\certify-copy.txt
'exit=' + `$LASTEXITCODE | Add-Content $work\certify-copy.txt
"@
Set-Content -Path "$work\alice-certify.ps1" -Value $runner -Encoding ASCII
$cred = New-Object System.Management.Automation.PSCredential(
    $UserName, (ConvertTo-SecureString $Password -AsPlainText -Force))
$p = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
    -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru -Wait `
    -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',"$work\alice-certify.ps1")
Write-Host "alice process exited, id=$($p.Id)"

if (Test-Path "$work\certify-copy.txt") {
    $raw = Get-Content "$work\certify-copy.txt" -Raw
    Write-Host "=== first 60 lines of Certify output ==="
    ($raw -split "`r?`n" | Select-Object -First 60) -join "`n" | Write-Host
    Write-Host "=== markers ==="
    foreach ($m in 'BEGIN CERTIFICATE','BEGIN RSA PRIVATE KEY','BEGIN PRIVATE KEY','PFX','base64','base 64') {
        Write-Host ("{0}: {1}" -f $m, ($raw -match [regex]::Escape($m)))
    }
} else {
    Write-Host 'certify-copy.txt missing'
}
Write-Host 'RESULT: CERTIFY_PROBE_DONE'
