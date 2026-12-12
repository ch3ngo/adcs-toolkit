<#
W3-14-srv01-certify-find.ps1
Wave 3: Windows-side enumeration with Certify 2.0 as LAB\alice, for the
enum-certify-windows.txt evidence file.

Runs as alice through CreateProcessWithLogonW because the vulnerable-template
list depends on alice's enrolment rights.
#>

param(
    [string]$Mac,
    [string]$UserName = 'LAB\alice',
    [string]$Password = 'P@ssw0rd-alice',
    [string]$OutFile = 'C:\lab\export\W3-certify-find.txt'
)

$ErrorActionPreference = 'Continue'
$body = @"
`$ErrorActionPreference = 'Continue'
& C:\tools\Certify.exe find /vulnerable --out-file $OutFile
'exit=' + `$LASTEXITCODE | Add-Content $OutFile
"@
Set-Content -Path 'C:\lab\w3-certify-find.ps1' -Value $body -Encoding ASCII
$cred = New-Object System.Management.Automation.PSCredential(
    $UserName, (ConvertTo-SecureString $Password -AsPlainText -Force))
$p = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
    -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru -Wait `
    -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','C:\lab\w3-certify-find.ps1')
Write-Host "alice child process exit=$($p.ExitCode)"
if (Test-Path $OutFile) {
    Get-Content $OutFile | Write-Host
} else {
    Write-Host 'no output file'
}
Write-Host 'RESULT: CERTIFY_FIND_DONE'
