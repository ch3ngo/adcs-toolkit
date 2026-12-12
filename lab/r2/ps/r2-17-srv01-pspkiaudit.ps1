$ErrorActionPreference='Continue'
Import-Module PSPKI -Force
. C:\tools\PSPKIAudit\PSPKIAudit-main\Code\Invoke-PKIAudit.ps1
$out='C:\lab\export\r2\07-pspkiaudit.txt'
"=== Invoke-PKIAudit as $env:USERNAME on $env:COMPUTERNAME $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ===" | Set-Content $out -Encoding UTF8
try {
  $r = Invoke-PKIAudit 2>&1 | Out-String -Width 220
  $r | Add-Content $out
  "INVOKE_OK" | Add-Content $out
} catch {
  ("INVOKE FAILED: " + $_.Exception.Message) | Add-Content $out
  $_.ScriptStackTrace | Add-Content $out
}
"exit=$LASTEXITCODE" | Add-Content $out
"bytes=" + (Get-Item $out).Length
Get-Content $out | Select-Object -First 60
Write-Host 'RESULT: R2_PSPKIAUDIT_DONE'
