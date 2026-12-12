<#
.SYNOPSIS
    Export the AD CS events certlog reconciles against.

.DESCRIPTION
    Produces two CSVs with exactly the columns `certlog reconcile` expects:

      ca-events.csv    4886 and 4887 from the CA's Security log
                       EventID,TimeCreated,RequestID,Requester,Attributes,SerialNumber

      auth-4768.csv    4768 from a domain controller's Security log
                       EventID,TimeCreated,TargetUserName,CertIssuerName,
                       CertSerialNumber,CertThumbprint

    TimeCreated is ISO 8601 with an offset. Fields the event does not carry are
    written as empty strings, never guessed. 4887 normally has no Attributes,
    which is why the reconciler also matches on the serial and the RequestID.

    Run on the CA for the CA events (or point -ComputerName at it) and on a DC
    for 4768. Reading the Security log needs local administrator or the
    "Manage auditing and security log" right.

.PARAMETER OutDir
    Directory for the CSVs. Created if missing.

.PARAMETER StartTime
    Start of the window. Default: 30 days ago.

.PARAMETER EndTime
    End of the window. Default: now.

.PARAMETER IncludeRaw
    Also write ca-events-raw.csv and auth-4768-raw.csv with one row per
    (EventID, DataName, Value). Use this on the first lab run to confirm the
    field names of the event schema on this build.

.EXAMPLE
    .\Export-AdcsEvents.ps1 -OutDir C:\lab\events -StartTime 2026-11-01

.EXAMPLE
    .\Export-AdcsEvents.ps1 -OutDir .\events -IncludeRaw
#>

[CmdletBinding()]
param(
    [string]$OutDir = ".",
    [datetime]$StartTime = (Get-Date).AddDays(-30),
    [datetime]$EndTime = (Get-Date),
    [string]$CaEventsFile = "ca-events.csv",
    [string]$AuthEventsFile = "auth-4768.csv",
    [switch]$IncludeRaw
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function New-OutputDirectory {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
    return (Resolve-Path -LiteralPath $Path).Path
}

function Get-SecurityEvents {
    param(
        [int[]]$Id,
        [datetime]$From,
        [datetime]$To
    )

    $filter = @{
        LogName   = "Security"
        Id        = $Id
        StartTime = $From
        EndTime   = $To
    }

    try {
        return @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop)
    }
    catch {
        # Get-WinEvent throws when the filter matches nothing, which is not an
        # error for this script.
        if ($_.Exception.Message -match "No events were found") {
            return @()
        }
        throw
    }
}

function Get-EventData {
    <#
        Returns an ordered dictionary of the EventData Data elements keyed by
        their Name attribute. Unnamed elements get a positional key so nothing
        is silently dropped.
    #>
    param([object]$Event)

    $data = [ordered]@{}
    $xml = [xml]$Event.ToXml()
    $nodes = $xml.Event.EventData.ChildNodes

    $index = 0
    foreach ($node in $nodes) {
        if ($node.LocalName -ne "Data") { continue }
        $name = $node.GetAttribute("Name")
        if ([string]::IsNullOrWhiteSpace($name)) {
            $name = "Data$index"
        }
        $data[$name] = [string]$node.InnerText
        $index++
    }
    return $data
}

function Get-FirstValue {
    param(
        [System.Collections.IDictionary]$Data,
        [string[]]$Names
    )

    foreach ($name in $Names) {
        foreach ($key in $Data.Keys) {
            if ([string]::Equals($key, $name, [System.StringComparison]::OrdinalIgnoreCase)) {
                return [string]$Data[$key]
            }
        }
    }
    return ""
}

function Export-RawEventData {
    param(
        [object[]]$Events,
        [string]$Path
    )

    $rows = foreach ($event in $Events) {
        $data = Get-EventData -Event $event
        foreach ($key in $data.Keys) {
            [pscustomobject]@{
                EventID   = $event.Id
                TimeCreated = $event.TimeCreated.ToString("o")
                DataName  = $key
                Value     = $data[$key]
            }
        }
    }
    if ($rows) {
        $rows | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
        Write-Host ("raw event data: {0}" -f $Path)
    }
}

function Convert-CaEvents {
    param([object[]]$Events)

    foreach ($event in $Events) {
        $data = Get-EventData -Event $event
        [pscustomobject]@{
            EventID      = $event.Id
            TimeCreated  = $event.TimeCreated.ToString("o")
            RequestID    = Get-FirstValue -Data $data -Names @("RequestId", "RequestID")
            Requester    = Get-FirstValue -Data $data -Names @("Requester", "RequesterName", "SubjectUserName")
            Attributes   = Get-FirstValue -Data $data -Names @("Attributes", "RequestAttributes")
            SerialNumber = Get-FirstValue -Data $data -Names @("SerialNumber", "Serial", "CertificateSerialNumber")
        }
    }
}

function Convert-AuthEvents {
    param([object[]]$Events)

    foreach ($event in $Events) {
        $data = Get-EventData -Event $event
        [pscustomobject]@{
            EventID          = $event.Id
            TimeCreated      = $event.TimeCreated.ToString("o")
            TargetUserName   = Get-FirstValue -Data $data -Names @("TargetUserName", "TargetUser")
            CertIssuerName   = Get-FirstValue -Data $data -Names @("CertIssuerName", "IssuerName")
            CertSerialNumber = Get-FirstValue -Data $data -Names @("CertSerialNumber", "CertificateSerialNumber")
            CertThumbprint   = Get-FirstValue -Data $data -Names @("CertThumbprint", "CertificateThumbprint")
        }
    }
}

$resolvedOut = New-OutputDirectory -Path $OutDir

Write-Host ("window: {0:o} to {1:o}" -f $StartTime, $EndTime)

$caEvents = @(Get-SecurityEvents -Id @(4886, 4887) -From $StartTime -To $EndTime)
Write-Host ("CA events (4886/4887): {0}" -f $caEvents.Count)

$caRows = @(Convert-CaEvents -Events $caEvents)
$caPath = Join-Path $resolvedOut $CaEventsFile
if ($caRows.Count -gt 0) {
    $caRows | Export-Csv -LiteralPath $caPath -NoTypeInformation -Encoding UTF8
}
else {
    "EventID,TimeCreated,RequestID,Requester,Attributes,SerialNumber" |
        Set-Content -LiteralPath $caPath -Encoding UTF8
}
Write-Host ("CA CSV: {0}" -f $caPath)

$authEvents = @(Get-SecurityEvents -Id @(4768) -From $StartTime -To $EndTime)
Write-Host ("4768 events: {0}" -f $authEvents.Count)

$authRows = @(Convert-AuthEvents -Events $authEvents)
$authPath = Join-Path $resolvedOut $AuthEventsFile
if ($authRows.Count -gt 0) {
    $authRows | Export-Csv -LiteralPath $authPath -NoTypeInformation -Encoding UTF8
}
else {
    "EventID,TimeCreated,TargetUserName,CertIssuerName,CertSerialNumber,CertThumbprint" |
        Set-Content -LiteralPath $authPath -Encoding UTF8
}
Write-Host ("4768 CSV: {0}" -f $authPath)

if ($IncludeRaw) {
    if ($caEvents.Count -gt 0) {
        Export-RawEventData -Events $caEvents -Path (Join-Path $resolvedOut "ca-events-raw.csv")
    }
    if ($authEvents.Count -gt 0) {
        Export-RawEventData -Events $authEvents -Path (Join-Path $resolvedOut "auth-4768-raw.csv")
    }
}
