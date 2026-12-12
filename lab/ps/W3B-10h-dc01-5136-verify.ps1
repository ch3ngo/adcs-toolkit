<#
W3B-10h-dc01-5136-verify.ps1
Wave 3 block 2b: prove the new SACLs actually produce 5136.

Three benign writes, one per object class:
  description on a template            (child, inherited audit ACE)
  description on the Templates container (container ACE)
  description on the CA01 computer object

For each: note the highest 5136 record id, write, wait for the event with a
bounded loop, then dump the fields a detection needs. The description values
are removed at the end, which is itself a write and produces another 5136.
#>

param([string]$Mac, [string]$OutDir = 'C:\lab\export\events')

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Import-Module ActiveDirectory
$cfg = (Get-ADRootDSE).configurationNamingContext
$pks = "CN=Public Key Services,CN=Services,$cfg"
$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s); Write-Host $s }

L "=== 5136 verification on $env:COMPUTERNAME at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ==="

function Get-MaxRecord {
    $e = Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=5136 } -MaxEvents 1 -ErrorAction SilentlyContinue
    if ($e) { return [int64]$e.RecordId } else { return 0 }
}

function Get-New5136([int64]$mark, [string]$dnMatch, [int]$timeoutSec = 30) {
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    while ((Get-Date) -lt $deadline) {
        $events = Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=5136; StartTime=(Get-Date).AddMinutes(-5) } -ErrorAction SilentlyContinue |
                  Where-Object { [int64]$_.RecordId -gt $mark }
        $hits = @()
        foreach ($e in $events) {
            $x = [xml]$e.ToXml()
            $data = @{}
            foreach ($d in $x.Event.EventData.Data) { $data[$d.Name] = $d.'#text' }
            if ($data['ObjectDN'] -eq $dnMatch) {
                $hits += [pscustomobject]@{
                    RecordId   = $e.RecordId
                    Time       = $e.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss')
                    ObjectDN   = $data['ObjectDN']
                    Attribute  = $data['AttributeLDAPDisplayName']
                    Value      = if ($data['AttributeValue']) { $data['AttributeValue'].Substring(0, [Math]::Min(80, $data['AttributeValue'].Length)) } else { '' }
                    Operation  = $data['OperationType']
                    Subject    = $data['SubjectUserName']
                    SubjectDN  = $data['SubjectDN']
                }
            }
        }
        if ($hits.Count -gt 0) { return $hits }
        Start-Sleep -Seconds 3
    }
    return @()
}

function Test-Write([string]$label, [string]$dn, [string]$value) {
    L ''
    L ("--- {0}" -f $label)
    L ("DN   : {0}" -f $dn)
    $mark = Get-MaxRecord
    L ("mark : {0}" -f $mark)
    Set-ADObject -Identity $dn -Description $value
    L ("wrote: description = {0}" -f $value)
    $hits = @(Get-New5136 -mark $mark -dnMatch $dn)
    if ($hits.Count -eq 0) {
        L 'RESULT: no 5136 for this write'
    } else {
        foreach ($h in $hits) {
            L ("5136 : record={0} {1} attr={2} op={3} subject={4}" -f $h.RecordId, $h.Time, $h.Attribute, $h.Operation, $h.Subject)
            L ("        value={0}" -f $h.Value)
        }
    }
    # leave the object clean; the removal is another audited write
    Set-ADObject -Identity $dn -Clear Description
    $script:lastCount = $hits.Count
}

$tplDn = "CN=ESC4-Writable,CN=Certificate Templates,$pks"
$contDn = "CN=Certificate Templates,$pks"
$caDn = 'CN=CA01,CN=Computers,DC=lab,DC=local'
$stamp = Get-Date -Format 'HHmmss'

$c1 = 0; $c2 = 0; $c3 = 0
Test-Write -label 'template (inherited audit ACE)' -dn $tplDn -value "w3b-sacl-probe-template-$stamp"; $c1 = $script:lastCount
Test-Write -label 'Certificate Templates container (own audit ACE)' -dn $contDn -value "w3b-sacl-probe-container-$stamp"; $c2 = $script:lastCount
Test-Write -label 'CA01 computer object (own audit ACE)' -dn $caDn -value "w3b-sacl-probe-ca01-$stamp"; $c3 = $script:lastCount

L ''
L ("summary: template={0} container={1} ca01={2}" -f $c1, $c2, $c3)

$out | Set-Content -Path "$OutDir\5136-verify.txt" -Encoding UTF8
Write-Host 'RESULT: VERIFY_5136_DONE'
