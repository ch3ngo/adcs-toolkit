<#
w3b12-40-ca01-4886-4887.ps1
Item 9 (block R1): dump Certification Services request events (4886 received,
4887 issued) with every field, so Requester vs Subject can be compared for an
on-behalf-of (ESC3) issuance.
#>
param([string]$Tag = 'probe', [int]$Last = 6)
$ErrorActionPreference = 'Continue'
Write-Host ("== {0} : {1} ==" -f $Tag, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
foreach ($id in @(4886, 4887, 4888)) {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=$id } -MaxEvents $Last -ErrorAction SilentlyContinue)
    Write-Host ("-- id={0} count={1}" -f $id, $ev.Count)
    foreach ($e in ($ev | Sort-Object TimeCreated)) {
        $x = [xml]$e.ToXml()
        $d = @{}
        $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = ($_.'#text' -replace "`r?`n", ' ') }
        Write-Host ("   [{0}] r={1}" -f $e.TimeCreated.ToString('dd/MM HH:mm:ss'), $e.RecordId)
        foreach ($k in @('RequestId','Requester','Subject','Attributes','Template','TemplateName','CertificateTemplate','RequestType','Disposition','RequesterName','SubjectName')) {
            if ($d.ContainsKey($k)) { Write-Host ("     {0} = {1}" -f $k, $d[$k]) }
        }
        # any field not in the list above, so nothing is missed
        $rest = $d.Keys | Where-Object { $_ -notin @('RequestId','Requester','Subject','Attributes','Template','TemplateName','CertificateTemplate','RequestType','Disposition','RequesterName','SubjectName') }
        if ($rest) { Write-Host ("     other: " + (($rest | ForEach-Object { "$_=$($d[$_])" }) -join ' | ')) }
    }
}
Write-Host ("RESULT: R1_REQEV_{0}_DONE" -f $Tag)
