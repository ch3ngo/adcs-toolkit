<#
.SYNOPSIS
Converts a captured Windows event into a detection-pack fixture JSON.

.DESCRIPTION
Reads one event from a live log (or an exported .evtx) and writes the same
shape the synthetic fixtures use: EventID, Channel, Computer, Provider and the
flattened EventData Data names at the top level. Sets "synthetic": false and
records the capture time.

This is the lab-wave bridge: the synthetic fixtures are replaced one by one
with real captures that keep the same field names, so the rules and KQL do not
change when the real event arrives.

.PARAMETER RecordId
Exact event record ID to capture. Preferred over a time filter.

.PARAMETER EventId
Event ID to search for when RecordId is not given.

.PARAMETER StartTime
Start of the search window. Defaults to one hour ago.

.PARAMETER LogName
Event log to read. Defaults to Security.

.PARAMETER ComputerName
Remote host to read from. Defaults to the local computer.

.PARAMETER Path
Path to an .evtx file instead of a live log.

.PARAMETER Rule
Rule stem the fixture belongs to, for example adcs_esc4_template_attribute_modified.

.PARAMETER Kind
positive or negative.

.PARAMETER OutFile
Target JSON path. The parent directory is created when missing.

.EXAMPLE
.\Convert-AdcsEventToFixture.ps1 -RecordId 123456 -Rule adcs_esc4_template_attribute_modified -Kind positive -OutFile ..\tests\fixtures\adcs_esc4_template_attribute_modified\positive.json
#>
[CmdletBinding(DefaultParameterSetName = 'Live')]
param(
    [Parameter(ParameterSetName = 'Live', Mandatory = $true)]
    [int]$RecordId,

    [Parameter(ParameterSetName = 'Live')]
    [int]$EventId,

    [Parameter(ParameterSetName = 'Live')]
    [datetime]$StartTime = (Get-Date).AddHours(-1),

    [Parameter(ParameterSetName = 'Live')]
    [string]$LogName = 'Security',

    [Parameter(ParameterSetName = 'Live')]
    [string]$ComputerName = $env:COMPUTERNAME,

    [Parameter(ParameterSetName = 'File', Mandatory = $true)]
    [string]$Path,

    [Parameter(Mandatory = $true)]
    [string]$Rule,

    [Parameter(Mandatory = $true)]
    [ValidateSet('positive', 'negative')]
    [string]$Kind,

    [Parameter(Mandatory = $true)]
    [string]$OutFile
)

if ($PSCmdlet.ParameterSetName -eq 'File') {
    $event = Get-WinEvent -Path $Path -MaxEvents 1 -ErrorAction Stop
}
elseif ($PSBoundParameters.ContainsKey('RecordId')) {
    $event = Get-WinEvent -ComputerName $ComputerName -LogName $LogName -FilterXPath "*[System[EventRecordID=$RecordId]]" -ErrorAction Stop |
        Select-Object -First 1
}
elseif ($EventId) {
    $event = Get-WinEvent -ComputerName $ComputerName `
        -FilterHashtable @{ LogName = $LogName; Id = $EventId; StartTime = $StartTime } `
        -MaxEvents 1 -ErrorAction Stop
}
else {
    throw 'Supply -RecordId, -EventId or -Path.'
}

if (-not $event) { throw 'No matching event found.' }

$xml = [xml]$event.ToXml()
$flat = [ordered]@{}
foreach ($node in $xml.Event.EventData.Data) {
    $name = [string]$node.Name
    if (-not $name) { continue }
    if ($flat.Contains($name)) {
        $index = 2
        while ($flat.Contains("$name$index")) { $index++ }
        $name = "$name$index"
    }
    $flat[$name] = [string]$node.'#text'
}

$payload = [ordered]@{
    synthetic = $false
    rule      = $Rule
    kind      = $Kind
    captured  = $event.TimeCreated.ToUniversalTime().ToString('o')
    note      = "Captured on $($event.MachineName) from $($event.LogName), record $($event.RecordId)."
    event     = [ordered]@{
        EventID   = [int]$event.Id
        Channel   = [string]$event.LogName
        Computer  = [string]$event.MachineName
        Provider  = [string]$event.ProviderName
        RecordId  = [int64]$event.RecordId
    }
}

foreach ($key in $flat.Keys) { $payload.event[$key] = $flat[$key] }

$directory = Split-Path -Parent $OutFile
if ($directory -and -not (Test-Path -LiteralPath $directory)) {
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
}

# Write UTF-8 without a BOM: Set-Content -Encoding UTF8 on PowerShell 5.1 emits
# a BOM, and the pack's test loader parses fixtures with json.loads, which
# rejects one ("Unexpected UTF-8 BOM"). Found on the first real capture,
# 02/12/2026.
$json = $payload | ConvertTo-Json -Depth 5
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($OutFile, $json, $utf8NoBom)
Write-Host "Wrote $OutFile (event $($event.Id), record $($event.RecordId))"
