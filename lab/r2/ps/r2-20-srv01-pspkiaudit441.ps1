$ErrorActionPreference='Continue'
$out='C:\lab\export\r2\07-pspkiaudit-441.txt'
$runner = @'
Import-Module 'C:\Program Files\WindowsPowerShell\Modules\PSPKI\4.4.1\PSPKI.psd1' -Force
. C:\tools\PSPKIAudit\PSPKIAudit-main\Code\Invoke-PKIAudit.ps1
"=== Invoke-PKIAudit as $env:USERNAME on $env:COMPUTERNAME $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') PSPKI 4.4.1 ===" | Set-Content C:\lab\export\r2\07-pspkiaudit-441.txt -Encoding UTF8
try { Invoke-PKIAudit 2>&1 | Out-String -Width 220 | Add-Content C:\lab\export\r2\07-pspkiaudit-441.txt; "INVOKE_OK" | Add-Content C:\lab\export\r2\07-pspkiaudit-441.txt }
catch { ("INVOKE FAILED: " + $_.Exception.Message) | Add-Content C:\lab\export\r2\07-pspkiaudit-441.txt; $_.ScriptStackTrace | Add-Content C:\lab\export\r2\07-pspkiaudit-441.txt }
'@
Set-Content -Path 'C:\lab\r2-20-run.ps1' -Value $runner -Encoding ASCII
$cred = New-Object System.Management.Automation.PSCredential('LAB\alice', (ConvertTo-SecureString 'P@ssw0rd-alice' -AsPlainText -Force))
$p = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru -Wait -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','C:\lab\r2-20-run.ps1')
"alice child exit=$($p.ExitCode)"
"bytes=" + (Get-Item $out -ErrorAction SilentlyContinue).Length
Get-Content $out -ErrorAction SilentlyContinue | Select-Object -First 100
Write-Host 'RESULT: R2_PSPKIAUDIT441_DONE'
