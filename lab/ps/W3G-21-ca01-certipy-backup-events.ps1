$ErrorActionPreference='Continue'
$since=(Get-Date).AddMinutes(-10)
Write-Host "events since $($since.ToString('dd/MM/yyyy HH:mm:ss'))"
Write-Host '--- System 7045/7046 (service create/delete) ---'
Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045,7046; StartTime=$since} -ErrorAction SilentlyContinue |
  ForEach-Object { $x=[xml]$_.ToXml(); $d=@{}; foreach($n in $x.Event.EventData.Data){$d[$n.Name]=$n.'#text'}
    "[{0}] {1} ServiceName={2} ImagePath={3}" -f $_.TimeCreated,$_.Id,$d['ServiceName'],$d['ImagePath'] }
Write-Host '--- Security 4876/4877/5058/5059/5061 ---'
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4876,4877,5058,5061; StartTime=$since} -ErrorAction SilentlyContinue |
  ForEach-Object { $x=[xml]$_.ToXml(); $d=@{}; foreach($n in $x.Event.EventData.Data){$d[$n.Name]=$n.'#text'}
    "[{0}] id={1} subject={2} KeyName={3} KeyType={4} Operation={5} ClientProcessId={6}" -f $_.TimeCreated,$_.Id,($d['SubjectUserName'] + '/' + $d['SubjectLogonId']),$d['KeyName'],$d['KeyType'],$d['Operation'],$d['ClientProcessId'] }
Write-Host '~CERTIPY_BACKUP_EVENTS_DONE'
