<#
w3b12-43-ca01-esc3-denied.ps1
Item 9 follow-up: the ESC3-Agent request 33 returned 0x80094812
(CERTSRV_E_TEMPLATE_DENIED) even though alice holds allow-Enroll on the
template. Dump the published template list, the 4888 message for the request and
the template's attributes as the CA sees them.
#>
$ErrorActionPreference = 'Continue'
Write-Host '== published templates mentioning ESC3 =='
& certutil.exe -CATemplates 2>&1 | Select-String -Pattern 'ESC3' | Out-String | Write-Host

Write-Host '== 4888 for request 33 =='
$ev = Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4888 } -MaxEvents 6 -ErrorAction SilentlyContinue |
      Where-Object { $_.Message -match 'RequestId:\s*33|Request ID:\s*33|33' } | Select-Object -First 2
foreach ($e in $ev) {
    Write-Host ("--- r={0} {1}" -f $e.RecordId, $e.TimeCreated)
    Write-Host ($e.Message)
    Write-Host '--- data:'
    $x = [xml]$e.ToXml(); $x.Event.EventData.Data | ForEach-Object { Write-Host ("   {0} = {1}" -f $_.Name, $_.'#text') }
}

Write-Host '== request 33 view =='
& certutil.exe -view -restrict "RequestID=33" -out "RequestID,RequesterName,Disposition,DispositionMessage,Template" 2>&1 |
    Select-String -Pattern 'Request|Disposition|Template' | Out-String | Write-Host
Write-Host "RESULT: R1_ESC3DENIED_DONE"
