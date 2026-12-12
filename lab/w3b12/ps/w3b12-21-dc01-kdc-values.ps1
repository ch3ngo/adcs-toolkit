<#
w3b12-21-dc01-kdc-values.ps1
Item 16: dump every KDC registry value and look for the backdating tolerance
that gates event 40 (CertificateBackdatingCompensation).
#>
$ErrorActionPreference = 'Continue'
Write-Host "== HKLM:\SYSTEM\CurrentControlSet\Services\Kdc =="
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc' |
    Select-Object * -ExcludeProperty PS* | Format-List | Out-String | Write-Host

Write-Host "== search for Backdating under Services\Kdc and CA policy =="
foreach ($p in @(
    'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc',
    'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
)) {
    Get-ChildItem $p -ErrorAction SilentlyContinue | ForEach-Object {
        $v = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        $props = $v.PSObject.Properties | Where-Object { $_.Name -match 'Backdat|Compensat' }
        foreach ($pr in $props) { Write-Host ("{0} : {1} = {2}" -f $_.PSPath, $pr.Name, $pr.Value) }
    }
}
& reg.exe query "HKLM\SYSTEM\CurrentControlSet\Services\Kdc" /s 2>&1 | Select-String -Pattern 'Backdat|Compensat' | Out-String | Write-Host
Write-Host "RESULT: R1_KDCVALUES_DONE"
