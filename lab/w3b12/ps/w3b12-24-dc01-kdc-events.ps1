<#
w3b12-24-dc01-kdc-events.ps1
Item 16: precise dump of the KDC provider's mapping events (39/40/41) and the
4768 outcomes. Filters on ProviderName, because System event 41 is also
Kernel-Power and would otherwise pollute the result.

  -Tag name
  -SinceMinutes n   window (default 90)
#>
param([string]$Tag = 'probe', [int]$SinceMinutes = 90)
$ErrorActionPreference = 'Continue'
$since = (Get-Date).AddMinutes(-1 * $SinceMinutes)
Write-Host ("== {0} : now {1}, window from {2} ==" -f $Tag, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'), $since.ToString('dd/MM/yyyy HH:mm:ss'))
$scbe = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc' -Name StrongCertificateBindingEnforcement -ErrorAction SilentlyContinue).StrongCertificateBindingEnforcement
if ($null -eq $scbe) { Write-Host 'SCBE=ABSENT' } else { Write-Host ("SCBE={0}" -f $scbe) }

Write-Host '== KDC mapping events (provider filter) =='
# ProviderName in FilterHashtable returns "The parameter is incorrect" on this
# build, so filter on the id and drop Kernel-Power's event 41 by provider name.
$raw = @(Get-WinEvent -FilterHashtable @{ LogName='System'; Id=@(39,40,41); StartTime=$since } -ErrorAction SilentlyContinue)
$ev = @($raw | Where-Object { $_.ProviderName -like '*Kerberos*' })
Write-Host ("raw_events={0} kdc_events={1}" -f $raw.Count, $ev.Count)
Write-Host ("count={0}" -f $ev.Count)
foreach ($e in ($ev | Sort-Object TimeCreated)) {
    $x = [xml]$e.ToXml()
    $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = ($_.'#text' -replace "`r?`n", ' ') }
    Write-Host ("--- id={0} level={1} {2}" -f $e.Id, $e.LevelDisplayName, $e.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'))
    foreach ($k in $d.Keys) { Write-Host ("    {0} = {1}" -f $k, $d[$k]) }
    Write-Host ("    text: " + (($e.Message -replace "`r?`n", ' ').Substring(0, [Math]::Min(200, ($e.Message -replace "`r?`n", ' ').Length))))
}

Write-Host '== 4768 since the window, non-zero status first =='
$t = @(Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4768; StartTime=$since } -ErrorAction SilentlyContinue)
Write-Host ("count={0}" -f $t.Count)
foreach ($e in ($t | Sort-Object TimeCreated | Select-Object -Last 10)) {
    $x = [xml]$e.ToXml(); $d = @{}
    $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    Write-Host ("--- {0} user={1} status={2} preauth={3} serial={4}" -f $e.TimeCreated.ToString('HH:mm:ss'), $d['TargetUserName'], $d['Status'], $d['PreAuthType'], $d['CertSerialNumber'])
    if ($d['CertSubject']) { Write-Host ("    cert={0} issuer={1}" -f $d['CertSubject'], $d['CertIssuer']) }
}
Write-Host ("RESULT: R1_KDCEV_{0}_DONE" -f $Tag)
