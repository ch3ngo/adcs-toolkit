<#
w3b12-37-ca01-5058-pidmap.ps1
Item 39: repeat the service start and the certutil backup while capturing the
exact process id of the operation and mapping every 5058 ClientProcessId to a
process name, so the rule can be built on process identity and event count
instead of on the (identical) Operation value.
#>
$ErrorActionPreference = 'Continue'
$key = 'LAB-CA01-CA'

function Last5058Id {
    (Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=5058 } -MaxEvents 1).RecordId
}
function NewKeyEvents {
    param([long]$After)
    Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=@(5058,5061) } -MaxEvents 60 -ErrorAction SilentlyContinue |
        Where-Object { $_.RecordId -gt $After } | Sort-Object TimeCreated
}
function Show-Ev {
    param($ev)
    $x = [xml]$ev.ToXml(); $d = @{}
    $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    if ($d['KeyName'] -ne $key) { return }
    $pid_ = $d['ClientProcessId']
    $proc = (Get-Process -Id $pid_ -ErrorAction SilentlyContinue).ProcessName
    if (-not $proc) { $proc = '(exited)' }
    Write-Host ("  id={0} r={1} time={2} user={3}\{4} logon={5} pid={6}({7}) op={8} keytype={9} rc={10}" -f `
        $ev.Id, $ev.RecordId, $ev.TimeCreated.ToString('dd/MM HH:mm:ss'), $d['SubjectDomainName'], `
        $d['SubjectUserName'], $d['SubjectLogonId'], $pid_, $proc, $d['Operation'], $d['KeyType'], $d['ReturnCode'])
}
function Show-Config {
    Write-Host ("  CA01 services: certsrv pid={0}" -f ((Get-Process certsrv -ErrorAction SilentlyContinue).Id -join ','))
}

Write-Host '== (a) CertSvc restart =='
$before = Last5058Id
Stop-Service CertSvc -Force; Start-Sleep -Seconds 4; Start-Service CertSvc; Start-Sleep -Seconds 8
Show-Config
NewKeyEvents -After $before | ForEach-Object { Show-Ev $_ }

Write-Host ''
Write-Host '== (b) certutil -backupkey, with the process id recorded =='
$before = Last5058Id
$dir = 'C:\lab\export\r1\ca-backup-certutil2'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$p = Start-Process -FilePath 'C:\Windows\System32\certutil.exe' -ArgumentList @('-backupkey','-p','labbackup',$dir) `
     -Wait -PassThru -NoNewWindow
Write-Host ("  certutil process id = {0}, exit = {1}" -f $p.Id, $p.ExitCode)
Start-Sleep -Seconds 3
NewKeyEvents -After $before | ForEach-Object { Show-Ev $_ }
Write-Host ("RESULT: R1_5058PID_DONE")
