<#
w3b10-60-events.ps1
Block-wide event summary for the w3b10 window (07:40 onward today).
CA01: counts per AD CS event ID plus samples of 4889 (pending), 4896 (revoke),
      4883/4884 (service stop/start) to correlate the H6/H7/H10/H11 state.
DC01: counts of 5136 (directory object changes) in the window, listing which
      objects (templates, KRA, enrollment services) changed.
#>
param([string]$Role = 'CA')
$ErrorActionPreference = 'Continue'
$start = (Get-Date).Date.AddHours(7).AddMinutes(40)
if ($Role -eq 'CA') {
    Write-Output "## CA01 AD CS event counts since $start"
    Get-WinEvent -FilterHashtable @{LogName='Security'; StartTime=$start} -ErrorAction SilentlyContinue |
        Where-Object { $_.Id -ge 4880 -and $_.Id -le 4900 } |
        Group-Object Id | Sort-Object Name | ForEach-Object { Write-Output ("  {0} : {1}" -f $_.Name, $_.Count) }
    foreach ($id in @(4889,4896)) {
        Write-Output "## samples of $id"
        Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$id; StartTime=$start} -MaxEvents 4 -ErrorAction SilentlyContinue |
            ForEach-Object {
                $rid = ($_.Properties | Where-Object { $_.Value -match '^\d+$' } | Select-Object -First 1).Value
                Write-Output ("  {0} RequestID~{1} requester={2}" -f $_.TimeCreated.ToUniversalTime().ToString('HH:mm:ss'), $rid, ($_.Message -split "`n" | Select-String 'Requester' | Select-Object -First 1))
            }
    }
} else {
    Write-Output "## DC01 directory-change events since $start"
    $ev = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5136; StartTime=$start} -ErrorAction SilentlyContinue
    Write-Output ("  total 5136: " + @($ev).Count)
    $ev | Select-Object -First 40 | ForEach-Object {
        $obj = ($_.Properties[6].Value)
        $attr = ($_.Properties[8].Value)
        Write-Output ("  {0} {1} attr={2}" -f $_.TimeCreated.ToUniversalTime().ToString('HH:mm:ss'), $obj, $attr)
    }
}
Write-Output 'RESULT: W3B10_EVENTS_OK'
