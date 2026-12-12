$ErrorActionPreference='Continue'
$s=[datetime]'2026-12-03 23:26:00'; $e=[datetime]'2026-12-03 23:31:00'
"== KDC 21 between $s and $e =="
$k=@(Get-WinEvent -LogName System -MaxEvents 4000 -ErrorAction SilentlyContinue | Where-Object { $_.Id -eq 21 -and $_.TimeCreated -ge $s -and $_.TimeCreated -le $e })
"count=$($k.Count)"
foreach($x in $k){ "--- $($x.TimeCreated.ToString('HH:mm:ss'))"; ($x.Message -split "`r?`n" | Select-Object -First 5) | ForEach-Object { "    " + $_.Trim() } }
"RESULT: R2_KDC21_WINDOW_OK"
