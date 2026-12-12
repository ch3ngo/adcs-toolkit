$ErrorActionPreference = 'Continue'
$runner = @'
& C:\tools\Certify.exe enum-templates --filter-vulnerable *> C:\lab\export\r2\04-certify-filter-vulnerable.txt
'exit=' + $LASTEXITCODE | Add-Content C:\lab\export\r2\04-certify-exits.txt
'@
Set-Content -Path 'C:\lab\r2-15-run.ps1' -Value $runner -Encoding ASCII
$cred = New-Object System.Management.Automation.PSCredential('LAB\alice', (ConvertTo-SecureString 'P@ssw0rd-alice' -AsPlainText -Force))
$p = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru -Wait -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','C:\lab\r2-15-run.ps1')
Write-Host "alice child exit=$($p.ExitCode)"
if (Test-Path 'C:\lab\export\r2\04-certify-filter-vulnerable.txt') { Write-Host ("bytes=" + (Get-Item 'C:\lab\export\r2\04-certify-filter-vulnerable.txt').Length) }
Write-Host 'RESULT: R2_CERTIFY_FILTER_DONE'
