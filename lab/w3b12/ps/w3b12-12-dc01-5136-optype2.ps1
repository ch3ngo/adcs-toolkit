<#
w3b12-12-dc01-5136-optype2.ps1
Item 38, second attempt: one write per step, with a read-back of the attribute
after each write and a bounded wait for the 5136, so the add event and the
delete event cannot be confused with an earlier run's record.
#>

$ErrorActionPreference = 'Stop'
$out = 'C:\lab\export\r1'
New-Item -ItemType Directory -Force -Path $out | Out-Null

$testDn  = 'CN=R1-OpTest2,CN=Users,DC=lab,DC=local'
$testSam = 'r1optest2'
$spn1    = 'http/r1op-a.lab.local'
$spn2    = 'http/r1op-b.lab.local'

if (Get-ADUser -Filter "sAMAccountName -eq '$testSam'" -ErrorAction SilentlyContinue) {
    Remove-ADUser -Identity $testSam -Confirm:$false
    Start-Sleep -Seconds 2
}
New-ADUser -Name 'R1-OpTest2' -SamAccountName $testSam -Enabled $true `
    -AccountPassword (ConvertTo-SecureString 'R1!OpTest2026' -AsPlainText -Force) `
    -Path 'CN=Users,DC=lab,DC=local'
$acl = Get-Acl -Path "AD:\$testDn" -Audit
$id  = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
$acl.AddAuditRule((New-Object System.DirectoryServices.ActiveDirectoryAuditRule(
    $id,
    [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty,
    [System.Security.AccessControl.AuditFlags]::Success)))
Set-Acl -Path "AD:\$testDn" -AclObject $acl
Start-Sleep -Seconds 3
Write-Host "test object ready with SACL"

function Last-5136Id {
    (Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=5136 } -MaxEvents 1).RecordId
}

function Wait-5136 {
    param([long]$After, [int]$TimeoutSec = 30)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $e = Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=5136 } -MaxEvents 60 -ErrorAction SilentlyContinue |
             Where-Object { $_.RecordId -gt $After -and $_.Message -match 'R1-OpTest2' }
        if ($e) { return $e }
        Start-Sleep -Milliseconds 700
    }
    return $null
}

function Show-Event {
    param($ev, [string]$label)
    $x = [xml]$ev.ToXml()
    $d = @{}
    $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    Write-Host ""
    Write-Host ("--- {0} : RecordId={1} at {2} ---" -f $label, $ev.RecordId, $ev.TimeCreated)
    Write-Host ("  Operation type rendered: " + (($ev.Message -split "`n" | Select-String -Pattern '^\s*Type:').ToString().Trim()))
    Write-Host ("  OperationType field     : " + $d['OperationType'])
    Write-Host ("  AttributeLDAPDisplayName: " + $d['AttributeLDAPDisplayName'])
    Write-Host ("  AttributeValue          : " + $d['AttributeValue'])
    Write-Host ("  Value                   : " + $d['Value'])
    Write-Host ("  ObjectDN                : " + $d['ObjectDN'])
    return $d
}

# --- step 1: add one value -------------------------------------------------
$after = Last-5136Id
Write-Host ""
Write-Host ("baseline last 5136 RecordId = {0}" -f $after)
Set-ADUser -Identity $testSam -Add @{ servicePrincipalName = $spn1 }
$readback = (Get-ADUser $testSam -Properties servicePrincipalName).servicePrincipalName
Write-Host ("read-back after add: {0}" -f ($readback -join ', '))
$ev1 = Wait-5136 -After $after
if (-not $ev1) { throw "no 5136 for the add" }
$d1 = Show-Event $ev1 'add'
$ev1.ToXml() | Out-File "$out\12-5136-value-added.xml" -Encoding utf8

# --- step 2: delete that value --------------------------------------------
$after2 = Last-5136Id
Write-Host ""
Write-Host ("last 5136 RecordId before delete = {0}" -f $after2)
Set-ADUser -Identity $testSam -Remove @{ servicePrincipalName = $spn1 }
$readback2 = (Get-ADUser $testSam -Properties servicePrincipalName).servicePrincipalName
Write-Host ("read-back after delete: '{0}'" -f (($readback2 -join ', ')))
$ev2 = Wait-5136 -After $after2
if (-not $ev2) { throw "no 5136 for the delete" }
$d2 = Show-Event $ev2 'delete'
$ev2.ToXml() | Out-File "$out\12-5136-value-deleted.xml" -Encoding utf8

# --- step 3: same thing through the raw LDAP API, to rule out Set-ADUser --
$after3 = Last-5136Id
$de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$testDn")
$de.Properties['servicePrincipalName'].Add($spn2)
$de.CommitChanges()
$de.Dispose()
Start-Sleep -Seconds 1
Write-Host ""
Write-Host ("read-back after raw add: " + (((Get-ADUser $testSam -Properties servicePrincipalName).servicePrincipalName) -join ', '))
$ev3 = Wait-5136 -After $after3
if ($ev3) { $d3 = Show-Event $ev3 'raw add' } else { Write-Host "no 5136 for the raw add" }

$after4 = Last-5136Id
$de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$testDn")
$vals = @($de.Properties['servicePrincipalName'].Value)
Write-Host ("raw values now: {0}" -f ($vals -join ', '))
$de.Properties['servicePrincipalName'].Remove($spn2)
$de.CommitChanges()
$de.Dispose()
Start-Sleep -Seconds 1
Write-Host ("read-back after raw delete: '{0}'" -f (((Get-ADUser $testSam -Properties servicePrincipalName).servicePrincipalName) -join ', '))
$ev4 = Wait-5136 -After $after4
if ($ev4) { $d4 = Show-Event $ev4 'raw delete' } else { Write-Host "no 5136 for the raw delete" }

Write-Host ""
Write-Host "== summary =="
foreach ($pair in @(@('add (Set-ADUser)', $ev1), @('delete (Set-ADUser)', $ev2), @('add (raw LDAP)', $ev3), @('delete (raw LDAP)', $ev4))) {
    if ($pair[1]) {
        $x = [xml]$pair[1].ToXml(); $d = @{}
        $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        Write-Host ("{0,-20} RecordId={1} OperationType={2}" -f $pair[0], $pair[1].RecordId, $d['OperationType'])
    }
}

Remove-ADUser -Identity $testSam -Confirm:$false
Write-Host ""
Write-Host "test object removed"
Write-Host "RESULT: R1_OPTYPE2_OK"
