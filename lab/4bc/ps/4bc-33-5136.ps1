<#
4bc-33-5136.ps1 - list recent 5136 events touching a DNS zone object.
Run on DC01. Writes C:\lab\export\4bc-5136-list.txt.
#>
param([int]$Minutes = 15)
$out = 'C:\lab\export\4bc-5136-list.txt'
$s = (Get-Date).AddMinutes(-1 * $Minutes)
$o = @()
$o += "window_start=$($s.ToString('dd/MM/yyyy HH:mm:ss')) now=$((Get-Date).ToString('dd/MM/yyyy HH:mm:ss'))"
$ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5136; StartTime = $s } -ErrorAction SilentlyContinue)
$o += "count=$($ev.Count)"
foreach ($e in $ev) {
    $x = [xml]$e.ToXml()
    $d = @{}
    foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    $o += ("{0} | {1} | {2} | {3}\{4} | {5}" -f $d['ObjectDN'], $d['AttributeLDAPDisplayName'], $d['OperationType'], $d['SubjectDomainName'], $d['SubjectUserName'], $d['AttributeValue'])
}
$o | Set-Content $out -Encoding UTF8
