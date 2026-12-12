<#
W3G-51-dpersist3-template-ace.ps1
DPERSIST3: plant a WriteOwner ACE for alice on a lab template, record the 5136,
then remove it. The Certificate Templates container already carries an
inheritable audit ACE (wave 3 block 2b, ps/W3B-10).
  -Action add | remove
#>
param([ValidateSet('add','remove')][string]$Action='add')
$ErrorActionPreference='Continue'
$dn = 'CN=ESC4-Writable,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local'
Write-Host ("target: {0}" -f $dn)
if ($Action -eq 'add') {
    & dsacls.exe $dn /G 'LAB\alice:WO' 2>&1 | Select-Object -Last 1 | ForEach-Object { "  $_" }
} else {
    & dsacls.exe $dn /R 'LAB\alice' 2>&1 | Select-Object -Last 1 | ForEach-Object { "  $_" }
}
& dsacls.exe $dn 2>&1 | Select-String -Pattern 'alice' | ForEach-Object { "  $($_.Line.Trim())" }
Start-Sleep -Seconds 2
Write-Host '--- 5136 on the template object in the last 5 minutes ---'
$since=(Get-Date).AddMinutes(-5)
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5136; StartTime=$since} -ErrorAction SilentlyContinue |
  Where-Object { $_.Message -match 'ESC4-Writable' } |
  ForEach-Object { $x=[xml]$_.ToXml(); $d=@{}; foreach($n in $x.Event.EventData.Data){$d[$n.Name]=$n.'#text'}
    "record={0} time={1} subject={2}\{3} attr={4} op={5}" -f $_.RecordId,$_.TimeCreated,$d['SubjectDomainName'],$d['SubjectUserName'],$d['AttributeLDAPDisplayName'],$d['OperationType'] }
Write-Host ("RESULT: DPERSIST3_{0}_DONE" -f $Action.ToUpper())
