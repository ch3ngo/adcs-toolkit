<#
W3G-20-ca01-backup-events.ps1
Golden-certificate detection gap (Q36): key-only backup vs database backup.
Runs both certutil backup forms on the lab CA and prints the CA/security
events each one produced.
#>
$ErrorActionPreference='Continue'
function Stamp { (Get-Date).ToString('dd/MM/yyyy HH:mm:ss') }
function ShowEvents($label, $since) {
    Write-Host ''
    Write-Host "--- events for $label (since $($since.ToString('HH:mm:ss'))) ---"
    $ids = 4876,4877,4878,4879,4880,4881,4882,4883,4884,4885,5058,5059,5061
    $ev = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$ids; StartTime=$since} -ErrorAction SilentlyContinue
    if (-not $ev) { Write-Host 'none' }
    foreach ($e in $ev) {
        $x = [xml]$e.ToXml()
        $d = @{}
        foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        switch ($e.Id) {
            5058 { Write-Host ("[{0}] 5058 {1} KeyName={2} KeyType={3} Subject={4} ClientProcessId={5} Status={6}" -f $e.TimeCreated,$e.ProviderName,$d['KeyName'],$d['KeyType'],$d['SubjectUserName'],$d['ClientProcessId'],$d['Status']) }
            5061 { Write-Host ("[{0}] 5061 {1} Operation={2} KeyName={3} Subject={4} ClientProcessId={5} Status={6}" -f $e.TimeCreated,$e.ProviderName,$d['Operation'],$d['KeyName'],$d['SubjectUserName'],$d['ClientProcessId'],$d['Status']) }
            default { Write-Host ("[{0}] {1} {2} :: {3}" -f $e.TimeCreated,$e.Id,$e.ProviderName,(($e.Message -replace "`r?`n",' ').Substring(0,[Math]::Min(180,($e.Message -replace "`r?`n",' ').Length)))) }
        }
    }
}
function ShowSystemEvents($label, $since) {
    Write-Host ''
    Write-Host "--- System log 7045/7040 for $label ---"
    $ev = Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045,7040; StartTime=$since} -ErrorAction SilentlyContinue
    if (-not $ev) { Write-Host 'none' }
    foreach ($e in $ev) {
        $x = [xml]$e.ToXml(); $d=@{}
        foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        Write-Host ("[{0}] {1} ServiceName={2} ImagePath={3} Type={4}" -f $e.TimeCreated,$e.Id,$d['ServiceName'],$d['ImagePath'],$d['ServiceType'])
    }
}

Write-Host "=== W3G-20 on $env:COMPUTERNAME at $(Stamp) ==="
Remove-Item C:\lab\gk-key,C:\lab\gk-full -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force C:\lab\gk-key,C:\lab\gk-full | Out-Null

Write-Host ''
Write-Host '--- A: key-only backup (certutil -backupKey) ---'
$t0 = Get-Date
& certutil.exe -p 'P@ssw0rd' -backupKey C:\lab\gk-key 2>&1 | Select-Object -Last 4
Start-Sleep -Seconds 2
ShowEvents 'key-only backup (certutil -backupKey)' $t0
ShowSystemEvents 'key-only backup' $t0
Write-Host ("files: {0}" -f ((Get-ChildItem C:\lab\gk-key | ForEach-Object { $_.Name }) -join ','))

Write-Host ''
Write-Host '--- B: database+key backup (certutil -backup) ---'
$t1 = Get-Date
& certutil.exe -p 'P@ssw0rd' -backup C:\lab\gk-full 2>&1 | Select-Object -Last 4
Start-Sleep -Seconds 2
ShowEvents 'database+key backup (certutil -backup)' $t1
ShowSystemEvents 'database+key backup' $t1
Write-Host ("files: {0}" -f ((Get-ChildItem C:\lab\gk-full | ForEach-Object { $_.Name }) -join ','))

Write-Host ''
Write-Host '--- exported key files on disk ---'
Get-ChildItem C:\lab\gk-key, C:\lab\gk-full -Filter *.p12 -ErrorAction SilentlyContinue | ForEach-Object { "  $($_.FullName) $($_.Length) bytes" }
Write-Host '~GK_BACKUP_DONE'
