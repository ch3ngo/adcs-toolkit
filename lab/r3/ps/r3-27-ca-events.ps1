<#
r3-27-ca-events.ps1
R3 item 17: export raw 4886/4887/4888 XML from the CA Security log.
Run on CA01. Writes C:\lab\export\r3-ca-events-<tag>.xml.
#>
param([int]$Minutes = 15, [string]$Tag = 'r3')
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null
$start = (Get-Date).AddMinutes(-1 * $Minutes)
$out = "C:\lab\export\r3-ca-events-$Tag.xml"
"<events start=`"$($start.ToString('dd/MM/yyyy HH:mm:ss'))`">" | Set-Content $out -Encoding UTF8
foreach ($id in @(4886, 4887, 4888)) {
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $id; StartTime = $start } -ErrorAction Stop)
        "<!-- id=$id count=$($ev.Count) -->" | Add-Content $out -Encoding UTF8
        foreach ($e in $ev) { $e.ToXml() | Add-Content $out -Encoding UTF8 }
    } catch { "<!-- id=$id error=$($_.Exception.Message) -->" | Add-Content $out -Encoding UTF8 }
}
"</events>" | Add-Content $out -Encoding UTF8
Write-Host "WROTE $out"
