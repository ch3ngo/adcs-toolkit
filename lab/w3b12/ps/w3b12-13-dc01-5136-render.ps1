<#
w3b12-13-dc01-5136-render.ps1
Item 38: render the two captured 5136 records (17375 add, 17378 delete) with
Get-WinEvent | Format-List so the "Value Added" / "Value Deleted" text is in the
evidence, and copy the raw XML out.
#>
$ErrorActionPreference = 'Stop'
$out = 'C:\lab\export\r1'
New-Item -ItemType Directory -Force -Path $out | Out-Null

foreach ($rid in @(17375, 17378)) {
    $ev = Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=5136 } -MaxEvents 400 |
          Where-Object { $_.RecordId -eq $rid }
    if (-not $ev) { Write-Host "RecordId $rid not found"; continue }
    Write-Host "==================== RecordId $rid ===================="
    $ev | Format-List TimeCreated, Id, LogName, ProviderName, LevelDisplayName, Message | Out-String -Width 200 | Write-Host
    $ev.ToXml() | Out-File "$out\13-5136-$rid.xml" -Encoding utf8
}
Write-Host "RESULT: R1_RENDER_OK"
