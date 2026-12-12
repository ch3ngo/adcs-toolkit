$ErrorActionPreference='Continue'
Write-Host ("Reset start " + (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
nltest /sc_verify:lab.local
$c = New-Object System.Management.Automation.PSCredential('LAB\Administrator',(ConvertTo-SecureString 'P@ssw0rd' -AsPlainText -Force))
try { Reset-ComputerMachinePassword -Credential $c -Server DC01.lab.local; 'RESET_OK' } catch { 'RESET_FAILED: ' + $_.Exception.Message }
Restart-Computer -Force
