<#
W3E-32-dc01-events.ps1
Time-bounded DC01 event export for the block 5 attack windows.
  -Label esc9    -Minutes 30
Writes C:\lab\export\events\<label>\
  dc-events.txt        human readable, one line per event
  dc-events.jsonl      one JSON object per event (for fixture conversion)
  fixtures-<id>.json   not here; the block uses Convert-AdcsEventToFixture.ps1
Also prints the 5136 records that carry userPrincipalName / altSecurityIdentities
so their RecordIds can be captured as real fixtures.
#>
param(
    [string]$Label = 'window',
    [int]$Minutes = 30
)

$ErrorActionPreference = 'Continue'
$dir = "C:\lab\export\events\$Label"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$since = (Get-Date).AddMinutes(-$Minutes)
$txt = "$dir\dc-events.txt"
$jsonl = "$dir\dc-events.jsonl"
Remove-Item $txt, $jsonl -ErrorAction SilentlyContinue

function Dump($log, $ids) {
    try {
        Get-WinEvent -FilterHashtable @{ LogName = $log; StartTime = $since; Id = $ids } -ErrorAction Stop
    } catch { @() }
}

$ev = @()
$ev += Dump 'Security' @(5136, 4738, 4768, 4769, 4624, 4765, 4657)
$ev += Dump 'System' @(21, 39, 40, 41)
$ev += Dump 'Microsoft-Windows-Kerberos-Key-Distribution-Center/Operational' @(21, 39, 40, 41)
$ev = $ev | Sort-Object TimeCreated

foreach ($e in $ev) {
    $data = @{}
    try {
        $x = [xml]$e.ToXml()
        foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $data[$d.Name] = [string]$d.'#text' } }
    } catch { }
    $attr = $data['AttributeLDAPDisplayName']
    $val = $data['AttributeValue']
    $line = "REC={0} ID={1} Time={2:o} Log={3} Subject={4} Target={5} Attr={6} Value={7}" -f `
        $e.RecordId, $e.Id, $e.TimeCreated, $e.LogName, $data['SubjectUserName'], $data['TargetUserName'], $attr, $val
    Add-Content $txt $line
    $obj = [pscustomobject]@{
        RecordId    = $e.RecordId
        EventID     = $e.Id
        Channel     = $e.LogName
        Computer    = $e.MachineName
        Provider    = $e.ProviderName
        TimeCreated = $e.TimeCreated.ToString('o')
        Data        = $data
    }
    Add-Content $jsonl ($obj | ConvertTo-Json -Compress -Depth 4)
}

Write-Host "events=$($ev.Count) window=${Minutes}min label=$Label"
Write-Host '--- 5136 on userPrincipalName / altSecurityIdentities / msDS-AllowedToActOnBehalfOfOtherIdentity ---'
Get-Content $txt | Select-String 'Attr=(userPrincipalName|altSecurityIdentities|msDS-AllowedToActOnBehalfOfOtherIdentity|mail)$|Attr=(userPrincipalName|altSecurityIdentities|msDS-AllowedToActOnBehalfOfOtherIdentity|mail) ' |
  ForEach-Object { Write-Host $_.Line }
Write-Host '--- KDC / certificate lines ---'
Get-Content $txt | Select-String 'ID=(21|39|40|41|4768) ' | ForEach-Object { Write-Host $_.Line }
Write-Host 'RESULT: W3E32_OK'
