param(
    [string]$OutDir = 'C:\lab\events-esc811',
    [datetime]$StartTime = (Get-Date).AddHours(-3),
    [datetime]$EndTime = (Get-Date).AddHours(1)
)
# Wave 3 block 4: CA01 event capture for the ESC8/ESC11 relay block.
# Captures the CA request/issue events with every field 4886/4887 actually carry
# (DCOMorRPC and AuthenticationService decide the detection rules), the network
# logons the relay leaves on CA01, and the IIS access log for /certsrv.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $OutDir, "$OutDir\iis" | Out-Null
$ids = 4880,4881,4882,4885,4886,4887,4888,4889,4890,4891,4892,4898,4899,4900

$rows = New-Object System.Collections.Generic.List[object]
$xml  = New-Object System.Collections.Generic.List[string]

foreach ($e in Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$ids; StartTime=$StartTime; EndTime=$EndTime} -ErrorAction SilentlyContinue) {
    $x = [xml]$e.ToXml()
    $d = @{}
    foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    $rows.Add([pscustomobject]@{
        TimeCreated           = $e.TimeCreated
        Id                    = $e.Id
        Subject               = $d['SubjectUserName']
        RequestId             = $d['RequestId']
        Requester             = $d['Requester']
        RequesterSid          = $d['RequesterSid']
        Attributes            = $d['Attributes']
        SerialNumber          = $d['SerialNumber']
        Disposition           = $d['Disposition']
        SubjectName           = $d['SubjectName']
        SAN                   = ($d.GetEnumerator() | Where-Object { $_.Key -match 'SAN|PrincipalName' } | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ';'
        DCOMorRPC             = $d['DCOMorRPC']
        AuthenticationService = $d['AuthenticationService']
        CallerName            = $d['CallerName']
        Entry                 = $d['Entry']
        NodePath              = $d['NodePath']
        OldValue              = $d['OldValue']
        NewValue              = $d['NewValue']
    })
    if ($e.Id -in 4886,4887,4888,4889) { $xml.Add($e.ToXml()) }
}

$rows | Sort-Object TimeCreated | Export-Csv "$OutDir\ca-events-esc811.csv" -NoTypeInformation -Encoding UTF8
$xml | Set-Content "$OutDir\ca-events-key.xml" -Encoding UTF8

# Field names actually present on this build, so the detection fixtures use real ones.
$probe = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4887; StartTime=$StartTime; EndTime=$EndTime} -MaxEvents 1 -ErrorAction SilentlyContinue
if ($probe) { ([xml]$probe.ToXml()).Event.EventData.Data | ForEach-Object { "$($_.Name)=$($_.'#text')" } | Set-Content "$OutDir\4887-fieldnames.txt" -Encoding UTF8 }

# Network logons: the relayed identity authenticating from the attacker.
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625; StartTime=$StartTime; EndTime=$EndTime} -ErrorAction SilentlyContinue |
  ForEach-Object {
    $d = @{}; foreach ($n in ([xml]$_.ToXml()).Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    [pscustomobject]@{ Time = $_.TimeCreated; Id = $_.Id; Target = $d['TargetUserName']; Domain = $d['TargetDomainName']
                       LogonType = $d['LogonType']; AuthPackage = $d['AuthenticationPackageName']; IpAddress = $d['IpAddress']
                       Workstation = $d['WorkstationName']; Status = $d['Status']; SubStatus = $d['SubStatus']; Process = $d['ProcessName'] }
  } | Sort-Object Time | Export-Csv "$OutDir\logons-4624-4625.csv" -NoTypeInformation -Encoding UTF8

# IIS logs (W3C) for the certsrv family, both bindings live on this host.
$logs = @(Get-ChildItem 'C:\inetpub\logs\LogFiles\W3SVC1\*.log' -ErrorAction SilentlyContinue |
          Where-Object { $_.LastWriteTime -gt $StartTime.AddHours(-1) })
foreach ($l in $logs) {
    Copy-Item $l.FullName "$OutDir\iis\$($l.Name)" -Force
}
# Raw HTTP.sys / IIS operational errors are usually absent on a clean lab; record the attempt.
$weblogs = $logs.Count

$rows | Group-Object Id | Select-Object Name,Count | Sort-Object Name | Format-Table -AutoSize | Out-String
"iis logs copied: $weblogs"
'RESULT: ESC811_CA_EVENTS_DONE'
