$ErrorActionPreference='Continue'
Write-Host '--- CA database: forged serial 1122334455667788 ---'
& certutil.exe -view -restrict "SerialNumber=1122334455667788" -out "SerialNumber,CommonName,RequestID,Disposition" 2>&1 | Select-Object -Last 6
Write-Host ''
Write-Host '--- 4886/4887 in the last 40 minutes ---'
$since=(Get-Date).AddMinutes(-40)
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4886,4887,4888; StartTime=$since} -ErrorAction SilentlyContinue |
  ForEach-Object { $x=[xml]$_.ToXml(); $d=@{}; foreach($n in $x.Event.EventData.Data){$d[$n.Name]=$n.'#text'}
    "[{0}] id={1} req={2} requester={3} serial={4} template={5}" -f $_.TimeCreated,$_.Id,$d['RequestId'],$d['Requester'],$d['SerialNumber'],$d['CertificateTemplate'] }
Write-Host ''
Write-Host '--- rollback to the software KSP ---'
& C:\lab\mockksp\scripts\Move-CaKeyToMockKsp.ps1 -Rollback 2>&1 | Select-Object -Last 12
Write-Host ''
Write-Host '--- post-rollback health ---'
& certutil.exe -getreg 'CA\CSP' 2>&1 | Select-String -Pattern 'Provider' | ForEach-Object { $_.Line.Trim() }
& certutil.exe -ping 2>&1 | Select-Object -Last 2
& certutil.exe -CRL 2>&1 | Select-Object -Last 2
Write-Host 'RESULT: ESC12_ROLLBACK_DONE'
