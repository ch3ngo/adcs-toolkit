<#
r2-05-export-events.ps1
Export a time-bounded set of AD CS / PKI events as raw XML plus a CSV summary.
  -Tag <name> -Minutes <n> [-Logs Security,Application,System] [-Ids ...]

Default IDs: Security 4657,4768,4771,5136 ; Application 4876,4877,4886,4887,
4888,4898,4899,4900,5058,5059,5061 ; System 7045.
Writes C:\lab\export\r2\<Tag>-events.txt (summary) and
C:\lab\export\r2\<Tag>-<log>-<id>.xml (raw XML per id).
#>
param(
  [string]$Tag = 'events',
  [int]$Minutes = 30,
  [string[]]$Logs = @('Security','Application','System'),
  [string]$Ids = ''
)
$ErrorActionPreference = 'Continue'
$dir = 'C:\lab\export\r2'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$start = (Get-Date).AddMinutes(-$Minutes)
$default = @{ Security = @(4657,4768,4771,5136); Application = @(4876,4877,4886,4887,4888,4898,4899,4900,5058,5059,5061); System = @(7045) }
$L = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $L.Add($s); Write-Host $s }
Say ("== {0} tag={1} window={2} min from {3} ==" -f $env:COMPUTERNAME, $Tag, $Minutes, $start.ToString('dd/MM/yyyy HH:mm:ss'))
foreach ($log in $Logs) {
    $want = if ($Ids) { $Ids.Split(',') | ForEach-Object { [int]$_ } } else { $default[$log] }
    if (-not $want) { continue }
    foreach ($id in $want) {
        $ev = @(Get-WinEvent -FilterHashtable @{LogName=$log; Id=$id; StartTime=$start} -ErrorAction SilentlyContinue)
        Say ("{0} {1}: {2}" -f $log, $id, $ev.Count)
        if ($ev.Count -gt 0) {
            $path = Join-Path $dir ("{0}-{1}-{2}.xml" -f $Tag, $log, $id)
            $first = $true
            foreach ($e in $ev) {
                if ($first) { Set-Content -Path $path -Value $e.ToXml() -Encoding UTF8; $first = $false }
                else { Add-Content -Path $path -Value $e.ToXml() -Encoding UTF8 }
            }
            foreach ($e in $ev) {
                $x = [xml]$e.ToXml()
                $d = @{}
                foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
                $pick = @('SubjectUserName','Requester','Subject','RequestId','CertificateTemplate','ObjectName','ObjectValueName','OperationType','ServiceName','ImagePath','TargetUserName','CertIssuerName','CertSerialNumber','Status','TicketOptions')
                $fields = ($pick | Where-Object { $d.ContainsKey($_) } | ForEach-Object { "$_=$($d[$_])" }) -join ' | '
                Say ("  {0} {1}" -f $e.TimeCreated.ToString('HH:mm:ss'), $fields)
            }
        }
    }
}
Say ("RESULT: R2_EVENTS_{0}_OK" -f $Tag)
$L -join "`r`n" | Set-Content -Path (Join-Path $dir "$Tag-events.txt") -Encoding UTF8
