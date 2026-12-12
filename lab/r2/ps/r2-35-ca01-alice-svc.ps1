$ErrorActionPreference='Continue'
$runner = @'
$o = "C:\lab\export\r2\35-alice-svc.txt"
"=== as $env:USERNAME on $env:COMPUTERNAME $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ===" | Set-Content $o -Encoding UTF8
"whoami /groups (admin check):" | Add-Content $o
(whoami /groups | Select-String -Pattern 'Administrators') | Add-Content $o
"--- sc.exe query CertSvc ---" | Add-Content $o
(sc.exe query CertSvc 2>&1) | Add-Content $o
"--- sc.exe stop CertSvc ---" | Add-Content $o
(sc.exe stop CertSvc 2>&1) | Add-Content $o
"sc_stop_exit=$LASTEXITCODE" | Add-Content $o
"--- Restart-Service CertSvc ---" | Add-Content $o
try { Restart-Service CertSvc -Force -ErrorAction Stop; "RESTART_OK" | Add-Content $o } catch { "RESTART_FAILED: $($_.Exception.Message)" | Add-Content $o }
"--- sc.exe query CertSvc after ---" | Add-Content $o
(sc.exe query CertSvc 2>&1) | Add-Content $o
'@
Set-Content -Path 'C:\lab\r2-35-run.ps1' -Value $runner -Encoding ASCII
$cred = New-Object System.Management.Automation.PSCredential('LAB\alice', (ConvertTo-SecureString 'P@ssw0rd-alice' -AsPlainText -Force))
$p = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru -Wait -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','C:\lab\r2-35-run.ps1')
"alice child exit=$($p.ExitCode)"
Get-Content 'C:\lab\export\r2\35-alice-svc.txt' -ErrorAction SilentlyContinue
"admin control: CertSvc=" + (Get-Service CertSvc).Status
"RESULT: R2_ALICE_SVC_DONE"
