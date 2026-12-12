$ErrorActionPreference='Continue'
$runner = @'
& C:\tools\Certify.exe enum-pkiobjects *> C:\lab\export\r2\13-certify-pkiobjects.txt
'exit=' + $LASTEXITCODE | Add-Content C:\lab\export\r2\13-certify-pkiobjects-exit.txt
'@
Set-Content -Path 'C:\lab\r2-21-run.ps1' -Value $runner -Encoding ASCII
$cred = New-Object System.Management.Automation.PSCredential('LAB\alice', (ConvertTo-SecureString 'P@ssw0rd-alice' -AsPlainText -Force))
$p = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru -Wait -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','C:\lab\r2-21-run.ps1')
"alice child exit=$($p.ExitCode)"
"bytes=" + (Get-Item C:\lab\export\r2\13-certify-pkiobjects.txt -ErrorAction SilentlyContinue).Length
Get-Content C:\lab\export\r2\13-certify-pkiobjects.txt -ErrorAction SilentlyContinue | Select-Object -First 30
Write-Host 'RESULT: R2_CERTIFY_PKIOBJECTS_DONE'
