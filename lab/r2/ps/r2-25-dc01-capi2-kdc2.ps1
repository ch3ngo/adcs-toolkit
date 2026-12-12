$ErrorActionPreference='Continue'
$out='C:\lab\export\r2\25-capi2-kdc.txt'
$L=New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $L.Add($s); Write-Host $s }
$t=(Get-Date).AddMinutes(-15)
Say "== CAPI2 operational events, id + first line =="
$ev=@(Get-WinEvent -LogName 'Microsoft-Windows-CAPI2/Operational' -MaxEvents 120 -ErrorAction SilentlyContinue)
Say ("count={0}" -f $ev.Count)
foreach($e in $ev){ if($e.TimeCreated -lt $t){continue}; Say ("{0} id={1} lvl={2} :: {3}" -f $e.TimeCreated.ToString('HH:mm:ss'),$e.Id,$e.LevelDisplayName,(($e.Message -split "`r?`n")[0])) }
Say "`n== KDC 21 in System, last 15 min =="
$k=@(Get-WinEvent -LogName System -MaxEvents 3000 -ErrorAction SilentlyContinue | Where-Object { $_.Id -eq 21 -and $_.TimeCreated -ge $t })
Say ("kdc21={0}" -f $k.Count)
foreach($e in $k){ Say ("--- {0} provider={1}" -f $e.TimeCreated.ToString('HH:mm:ss'),$e.ProviderName); ($e.Message -split "`r?`n" | Select-Object -First 6) | ForEach-Object { Say ("    " + $_.Trim()) } }
Say 'RESULT: R2_CAPI2_KDC2_OK'
$L -join "`r`n" | Set-Content $out -Encoding UTF8
