<#
r3-25-dc-security-events.ps1
R3 items 15/17: export the raw 4624 / 4768 / 4769 XML for a time window so the
Schannel and PKINIT logons can be attributed to a specific certificate.
Run on DC01. Writes C:\lab\export\r3-sec-<tag>.xml.
#>
param([int]$Minutes = 90, [string]$Tag = 'r3')
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null
$start = (Get-Date).AddMinutes(-1 * $Minutes)
$out = "C:\lab\export\r3-sec-$Tag.xml"
"<events start=`"$($start.ToString('dd/MM/yyyy HH:mm:ss'))`">" | Set-Content $out -Encoding UTF8
foreach ($id in @(4624, 4768, 4769)) {
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $id; StartTime = $start } -ErrorAction Stop)
        "<!-- id=$id count=$($ev.Count) -->" | Add-Content $out -Encoding UTF8
        foreach ($e in $ev) { $e.ToXml() | Add-Content $out -Encoding UTF8 }
    } catch { "<!-- id=$id error=$($_.Exception.Message) -->" | Add-Content $out -Encoding UTF8 }
}
"</events>" | Add-Content $out -Encoding UTF8
Write-Host "WROTE $out"
