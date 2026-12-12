$ErrorActionPreference='Continue'
$out='C:\lab\export\r2\24-capi2-kdc.txt'
$L=New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $L.Add($s); Write-Host $s }
$t=(Get-Date).AddMinutes(-12)
Say "== CAPI2 operational, last 12 min, LDAP/CRL lines =="
$ev=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CAPI2/Operational'; StartTime=$t} -ErrorAction SilentlyContinue)
Say ("capi2_events={0}" -f $ev.Count)
foreach($e in $ev){
  $m=$e.Message
  if($m -match 'ldap|CRL|revocation|Retrieving|URL'){
    Say ("--- {0} id={1} level={2}" -f $e.TimeCreated.ToString('HH:mm:ss'),$e.Id,$e.LevelDisplayName)
    ($m -split "`r?`n" | Where-Object { $_ -match 'ldap|CRL|revocation|Retrieving|URL|status|0x' } | Select-Object -First 12) | ForEach-Object { Say ("    " + $_.Trim()) }
  }
}
Say "`n== KDC event 21 (System), last 12 min =="
$k=@(Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-Kerberos-Key-Distribution-Center'; Id=21; StartTime=$t} -ErrorAction SilentlyContinue)
Say ("kdc21={0}" -f $k.Count)
foreach($e in $k){ Say ("--- {0}" -f $e.TimeCreated.ToString('HH:mm:ss')); ($e.Message -split "`r?`n" | Select-Object -First 8) | ForEach-Object { Say ("    " + $_.Trim()) } }
Say 'RESULT: R2_CAPI2_KDC_OK'
$L -join "`r`n" | Set-Content $out -Encoding UTF8
