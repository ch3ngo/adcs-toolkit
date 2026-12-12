$ErrorActionPreference='Continue'
$out='C:\lab\export\r2\26-capi2.xml'
$t=(Get-Date).AddMinutes(-15)
$ev=@(Get-WinEvent -LogName 'Microsoft-Windows-CAPI2/Operational' -MaxEvents 200 -ErrorAction SilentlyContinue | Where-Object { $_.TimeCreated -ge $t -and $_.Id -in 10,11,30,80,81,82,90 })
"count=$($ev.Count)" | Set-Content $out -Encoding UTF8
foreach($e in $ev){ Add-Content $out $e.ToXml() -Encoding UTF8 }
Write-Host "bytes=$((Get-Item $out).Length)"
Write-Host 'RESULT: R2_CAPI2_XML_OK'
