<#
W3G-30-dc01-shadow-grants.ps1
Wave 3 block 7 setup for Q37: alice gets GenericWrite on bob and on SRV01$.
dsacls is used so the change is a plain DACL edit, idempotent by revoke+grant.
-Off removes the grant. The 5136 SACL for CN=Bob already exists (block 5,
ps/W3E-13-dc01-user-sacl.ps1).
#>
param([switch]$Off)
$ErrorActionPreference='Stop'
$targets = @(
    'CN=Bob,CN=Users,DC=lab,DC=local',
    'CN=SRV01,CN=Computers,DC=lab,DC=local'
)
foreach ($dn in $targets) {
    Write-Host "--- $dn"
    & dsacls.exe $dn /R "LAB\alice" 2>&1 | Select-Object -Last 1 | ForEach-Object { "  revoke: $_" }
    if (-not $Off) {
        & dsacls.exe $dn /G "LAB\alice:GW" 2>&1 | Select-Object -Last 1 | ForEach-Object { "  grant: $_" }
    }
    & dsacls.exe $dn 2>&1 | Select-String -Pattern 'alice' | ForEach-Object { "  $($_.Line.Trim())" }
}
Write-Host 'RESULT: SHADOW_GRANTS_DONE'
