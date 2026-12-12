param([int]$Tail = 40)
# Wave 3 block 4: tail the current IIS W3SVC1 log with only the fields that matter
# for the ESC8 relay (time, c-ip, method, uri-stem, status, sub-status, user agent).
$dir = 'C:\inetpub\logs\LogFiles\W3SVC1'
$log = Get-ChildItem $dir -Filter '*.log' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
"log: $($log.FullName)"
Get-Content $log.FullName -Tail $Tail | Where-Object { $_ -notmatch '^#' } | ForEach-Object {
    $f = $_ -split ' '
    if ($f.Count -ge 12) {
        "{0} {1} {2} {3} {4} {5} {6} {7} {8}" -f $f[1], $f[2], $f[4], $f[5], $f[8], $f[9], $f[10], $f[11], ($f[9..($f.Count-1)] -join ' ' | Select-Object -First 1)
    } else { $_ }
}
'RESULT: IIS_TAIL_DONE'
