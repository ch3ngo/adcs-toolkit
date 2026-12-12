<#
w3b10-54-kra-container.ps1 (H12)
As LAB\Administrator: run the krarecover KRA container audit live with an
explicit DC, and save the baseline JSON.
#>
$ErrorActionPreference = 'Continue'
Import-Module C:\lab\krarecover\krarecover.psd1 -Force
Write-Output ("whoami: " + (whoami))
Get-KraContainer -Server dc01.lab.local -SaveBaseline C:\lab\kra\kra-baseline-w3b10.json | ConvertTo-Json -Depth 6
Write-Output 'RESULT: W3B10_KRACONTAINER_OK'
