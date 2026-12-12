param(
    [string]$OutDir = 'C:\lab\events-esc7',
    [datetime]$StartTime = (Get-Date).AddHours(-3),
    [datetime]$EndTime = (Get-Date).AddHours(1)
)
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$ids = 4880,4881,4882,4885,4886,4887,4888,4889,4890,4891,4892,4898,4899,4900

$rows = New-Object System.Collections.Generic.List[object]
$xml  = New-Object System.Collections.Generic.List[string]

foreach ($e in Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$ids; StartTime=$StartTime; EndTime=$EndTime} -ErrorAction SilentlyContinue) {
    $x = [xml]$e.ToXml()
    $d = @{}
    foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    $rows.Add([pscustomobject]@{
        TimeCreated = $e.TimeCreated
        Id          = $e.Id
        Subject     = $d['SubjectUserName']
        RequestId   = $d['RequestId']
        Requester   = $d['Requester']
        Attributes  = $d['Attributes']
        Entry       = $d['Entry']
        NodePath    = $d['NodePath']
        OldValue    = $d['OldValue']
        NewValue    = $d['NewValue']
        Role        = ($d.GetEnumerator() | Where-Object { $_.Key -match 'Role|Officer|Manager' } | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ';'
    })
    if ($e.Id -in 4882,4888,4890,4891,4892) { $xml.Add($e.ToXml()) }
}

$rows | Sort-Object TimeCreated | Export-Csv "$OutDir\ca-events-esc7.csv" -NoTypeInformation -Encoding UTF8
$xml | Set-Content "$OutDir\ca-events-key.xml" -Encoding UTF8
$rows | Group-Object Id | Select-Object Name,Count | Sort-Object Name | Format-Table -AutoSize | Out-String
"raw key events: $($xml.Count)"
'RESULT: ESC7_CA_EVENTS_DONE'
