<#
h13r-46-dc-capi2-xml.ps1  (run on DC01)
Raw XML of the most recent CAPI2 chain-build events, so the revocation result
the KDC sees can be read from the event fields rather than the rendered text.
#>
$ErrorActionPreference='Continue'
$o='C:\lab\out\h13r-dc-capi2-xml.txt'
New-Item -ItemType Directory -Force 'C:\lab\out' | Out-Null
Remove-Item $o -ErrorAction SilentlyContinue
"=== CAPI2 XML dump $(Get-Date -Format o) ===" | Out-File $o -Encoding utf8
$ev = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CAPI2/Operational'; StartTime=(Get-Date).AddMinutes(-15)} -ErrorAction SilentlyContinue
$ev | Where-Object { $_.Id -in 11,30,31,32,33,90 } | Select-Object -First 40 | ForEach-Object {
  "----- id=$($_.Id) time=$($_.TimeCreated) -----" | Out-File $o -Append -Encoding utf8
  $_.ToXml() | Out-File $o -Append -Encoding utf8
}
'RESULT: H13R_CAPI2_XML_OK' | Out-File $o -Append -Encoding utf8
Write-Host "wrote $o size=$((Get-Item $o).Length)"
