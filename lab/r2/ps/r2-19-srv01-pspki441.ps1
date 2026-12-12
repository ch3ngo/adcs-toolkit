$ErrorActionPreference='Continue'
$dest='C:\Program Files\WindowsPowerShell\Modules\PSPKI\4.4.1'
Remove-Item $dest -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Expand-Archive C:\lab\pspki441.zip -DestinationPath $dest -Force
Remove-Module PSPKI -Force -ErrorAction SilentlyContinue
Import-Module "$dest\PSPKI.psd1" -Force
Get-Module PSPKI | Select-Object Name,Version,ModuleBase | Format-List | Out-String
Get-Command Get-CertificationAuthority | Select-Object Name,Source | Format-List | Out-String
Write-Host 'RESULT: R2_PSPKI441_IMPORTED'
