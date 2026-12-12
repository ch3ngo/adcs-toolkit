$ErrorActionPreference='Continue'
$dest='C:\Program Files\WindowsPowerShell\Modules\PSPKI\3.7.2'
Remove-Item $dest -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Expand-Archive C:\lab\pspki.zip -DestinationPath $dest -Force
Import-Module PSPKI -Force -ErrorAction Continue
"== PSPKI =="
Get-Module PSPKI | Select-Object Name,Version,ModuleBase | Format-List | Out-String
Get-Command Get-CertificationAuthority -ErrorAction SilentlyContinue | Select-Object Name,Source | Format-List | Out-String
"== Invoke-PKIAudit =="
$sw=[Diagnostics.Stopwatch]::StartNew()
& C:\tools\PSPKIAudit\PSPKIAudit-main\Code\Invoke-PKIAudit.ps1 *> C:\lab\export\r2\07-pspkiaudit.txt
"exit=$LASTEXITCODE elapsed=$($sw.Elapsed.TotalSeconds)"
"bytes=" + (Get-Item C:\lab\export\r2\07-pspkiaudit.txt -ErrorAction SilentlyContinue).Length
Get-Content C:\lab\export\r2\07-pspkiaudit.txt -ErrorAction SilentlyContinue | Select-Object -First 40
Write-Host 'RESULT: R2_PSPKI_DONE'
