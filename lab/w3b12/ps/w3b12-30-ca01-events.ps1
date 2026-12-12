<#
w3b12-30-ca01-events.ps1
Item 39 (block R1): dump Certification Services key events (5058 key file
operation, 5061 cryptographic operation, plus 4876/4877 if present) with every
field, for one operation at a time.

  -Tag name       label
  -Last n         how many of each id (default 12)
#>

param(
    [string]$Tag = 'probe',
    [int]$Last = 12
)

$ErrorActionPreference = 'Continue'
Write-Host ("== {0} : {1} ==" -f $Tag, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Write-Host ("host={0} certsvc={1}" -f $env:COMPUTERNAME, (Get-Service CertSvc).Status)

foreach ($id in @(5058, 5061, 4876, 4877, 4882, 4885)) {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=$id } -MaxEvents $Last -ErrorAction SilentlyContinue)
    Write-Host ("-- id={0} count={1}" -f $id, $ev.Count)
    foreach ($e in ($ev | Sort-Object TimeCreated)) {
        $x = [xml]$e.ToXml()
        $pairs = @()
        $x.Event.EventData.Data | ForEach-Object {
            $v = ($_.'#text' -replace "`r?`n", ' ')
            if ($v.Length -gt 90) { $v = $v.Substring(0, 90) + '...' }
            $pairs += ("{0}={1}" -f $_.Name, $v)
        }
        Write-Host ("   [{0}] r={1} {2}" -f $e.TimeCreated.ToString('dd/MM HH:mm:ss'), $e.RecordId, ($pairs -join ' | '))
    }
}

Write-Host ("RESULT: R1_CAEV_{0}_DONE" -f $Tag)
