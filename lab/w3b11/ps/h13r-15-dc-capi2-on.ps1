<#
h13r-15-dc-capi2-on.ps1  (run on DC01)
Enable and clear the CAPI2 Operational log so the post-revocation PKINIT chain
build the KDC performs is captured, whatever its outcome.
#>
$ErrorActionPreference='Continue'
Write-Host "=== CAPI2 enable $(Get-Date -Format o) ==="
& wevtutil sl Microsoft-Windows-CAPI2/Operational /e:true 2>&1
& wevtutil cl Microsoft-Windows-CAPI2/Operational 2>&1
& wevtutil gl Microsoft-Windows-CAPI2/Operational 2>&1 | Select-String -Pattern 'enabled|retention|maxSize'
Write-Host 'RESULT: H13R_CAPI2_ON_OK'
