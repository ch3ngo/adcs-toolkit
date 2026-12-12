<#
r2-13-srv01-certify.ps1
Items 4 and 67 on SRV01 as LAB\alice:
  - Certify find --current-user and --vulnerable (item 4: does the Enroll ACE
    naming a user make ESC1-SAN visible to --current-user while
    --vulnerable misses it?)
  - Certify request for ESC1-SAN with --upn administrator and --sid -500
    (item 67: raw request for the 4886/4887 XML capture)
All output files land in C:\lab\export\r2\.
#>
$ErrorActionPreference = 'Continue'
$work = 'C:\lab\export\r2'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$runner = @'
$ErrorActionPreference = 'Continue'
& C:\tools\Certify.exe find --current-user --out-file C:\lab\export\r2\04-certify-currentuser.txt
'exit-current-user=' + $LASTEXITCODE | Add-Content C:\lab\export\r2\04-certify-exits.txt
& C:\tools\Certify.exe find --vulnerable --out-file C:\lab\export\r2\04-certify-vulnerable.txt
'exit-vulnerable=' + $LASTEXITCODE | Add-Content C:\lab\export\r2\04-certify-exits.txt
& C:\tools\Certify.exe request --ca CA01.lab.local\LAB-CA01-CA --template ESC1-SAN --upn administrator@lab.local --sid S-1-5-21-1111111111-2222222222-3333333333-500 --out-file C:\lab\export\r2\67-certify-request.txt
'exit-request=' + $LASTEXITCODE | Add-Content C:\lab\export\r2\04-certify-exits.txt
'@
Set-Content -Path 'C:\lab\r2-13-run.ps1' -Value $runner -Encoding ASCII
$cred = New-Object System.Management.Automation.PSCredential('LAB\alice', (ConvertTo-SecureString 'P@ssw0rd-alice' -AsPlainText -Force))
$p = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru -Wait -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','C:\lab\r2-13-run.ps1')
Write-Host "alice child exit=$($p.ExitCode)"
foreach ($f in @('04-certify-currentuser.txt','04-certify-vulnerable.txt','67-certify-request.txt','04-certify-exits.txt')) {
    Write-Host "`n===== $f ====="
    if (Test-Path "$work\$f") { Get-Content "$work\$f" | Write-Host } else { Write-Host 'MISSING' }
}
Write-Host 'RESULT: R2_CERTIFY_DONE'
