<#
w3b12-10-dc01-5136-optype.ps1
Item 38 (block R1): establish what %%14674 and %%14675 mean on this DC.

Method: a disposable user object with an explicit object SACL (the inherited PKI
audit ACEs do not cover CN=Users), then two separate writes against one
multivalued attribute:
  1. add one servicePrincipalName value      -> expected "Value Added"
  2. delete that same value                  -> expected "Value Deleted"
Both 5136 records are rendered with Get-WinEvent | Format-List so the message
text is visible, and the raw XML is dumped so the fixture writer gets the exact
Data element names.
#>

$ErrorActionPreference = 'Stop'
$out = 'C:\lab\export\r1'
New-Item -ItemType Directory -Force -Path $out | Out-Null

$testDn   = 'CN=R1-OpTest,CN=Users,DC=lab,DC=local'
$testSam  = 'r1optest'
$testSpn  = 'http/r1optest.lab.local'
$since    = (Get-Date).AddMinutes(-2)

# --- clean slate ------------------------------------------------------------
if (Get-ADUser -Filter "sAMAccountName -eq '$testSam'" -ErrorAction SilentlyContinue) {
    Remove-ADUser -Identity $testSam -Confirm:$false
    Start-Sleep -Seconds 2
}

New-ADUser -Name 'R1-OpTest' -SamAccountName $testSam -Enabled $true `
    -AccountPassword (ConvertTo-SecureString 'R1!OpTest2026' -AsPlainText -Force) `
    -Path 'CN=Users,DC=lab,DC=local'
Write-Host "created $testDn"

# --- explicit SACL: Everyone, WriteProperty, Success ------------------------
# Get-Acl on the AD: provider retrieves the security descriptor including the
# SACL; DirectoryEntry.ObjectSecurity cannot modify a SACL it did not read
# ("The system acl cannot be modified as it was not retrieved from the backend
# store"), which is why the provider route is used.
$acl = Get-Acl -Path "AD:\$testDn" -Audit
$id  = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
$rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule(
    $id,
    [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty,
    [System.Security.AccessControl.AuditFlags]::Success)
$acl.AddAuditRule($rule)
Set-Acl -Path "AD:\$testDn" -AclObject $acl
$check = (Get-Acl -Path "AD:\$testDn" -Audit).GetAuditRules($true, $true, [System.Security.Principal.SecurityIdentifier])
Write-Host ("SACL set on {0}; audit rules now: {1}" -f $testDn, ($check | Measure-Object).Count)
$check | ForEach-Object { Write-Host ("  {0} {1} {2}" -f $_.IdentityReference, $_.ActiveDirectoryRights, $_.AuditFlags) }
Start-Sleep -Seconds 2

function Get-OpTypeEvents {
    param([string]$Dn)
    # -MaxEvents on the Id-only filter is fast and avoids FilterHashtable
    # StartTime, which returned nothing for the same window in the first run.
    Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=5136 } -MaxEvents 200 -ErrorAction Stop |
        Where-Object { $_.Message -match [regex]::Escape($Dn) }
}

# --- 1. add a value ---------------------------------------------------------
Write-Host ""
Write-Host "== write 1: add SPN $testSpn =="
Set-ADUser -Identity $testSam -Add @{ servicePrincipalName = $testSpn }
Start-Sleep -Seconds 3
$evAdd = Get-OpTypeEvents -Dn $testDn | Sort-Object TimeCreated | Select-Object -Last 1
if (-not $evAdd) { throw "no 5136 after add" }
Write-Host "--- rendered message (add) ---"
$evAdd | Format-List TimeCreated, Id, LogName, ProviderName, Message | Out-String -Width 200 | Write-Host
Write-Host "--- data fields (add) ---"
$xmlAdd = [xml]$evAdd.ToXml()
$xmlAdd.Event.EventData.Data | ForEach-Object { Write-Host ("{0} = {1}" -f $_.Name, $_.'#text') }
$evAdd.ToXml() | Out-File "$out\10-5136-add.xml" -Encoding utf8

# --- 2. delete the same value ----------------------------------------------
$since2 = (Get-Date).AddSeconds(-5)
Write-Host ""
Write-Host "== write 2: delete SPN $testSpn =="
Set-ADUser -Identity $testSam -Remove @{ servicePrincipalName = $testSpn }
Start-Sleep -Seconds 3
$evDel = Get-OpTypeEvents -Dn $testDn | Where-Object { $_.RecordId -gt $evAdd.RecordId } |
    Sort-Object TimeCreated | Select-Object -Last 1
if (-not $evDel) { throw "no 5136 after delete" }
Write-Host "--- rendered message (delete) ---"
$evDel | Format-List TimeCreated, Id, LogName, ProviderName, Message | Out-String -Width 200 | Write-Host
Write-Host "--- data fields (delete) ---"
$xmlDel = [xml]$evDel.ToXml()
$xmlDel.Event.EventData.Data | ForEach-Object { Write-Host ("{0} = {1}" -f $_.Name, $_.'#text') }
$evDel.ToXml() | Out-File "$out\10-5136-delete.xml" -Encoding utf8

# --- 3. the two side by side, only the differing fields --------------------
Write-Host ""
Write-Host "== comparison =="
foreach ($e in @($evAdd, $evDel)) {
    $x = [xml]$e.ToXml()
    $d = @{}
    $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    Write-Host ("RecordId={0} OperationType={1} AttributeValueLen={2} ValueLen={3}" -f `
        $e.RecordId, $d['OperationType'], $d['AttributeValue'].Length, $d['Value'].Length)
    Write-Host ("  AttributeLDAPDisplayName={0}" -f $d['AttributeLDAPDisplayName'])
    Write-Host ("  AttributeValue={0}" -f $d['AttributeValue'])
    Write-Host ("  Value={0}" -f $d['Value'])
}

# --- 4. also confirm the numeric mapping from the provider metadata --------
Write-Host ""
Write-Host "== operation type strings as stored (both codes) =="
foreach ($e in @($evAdd, $evDel)) {
    $x = [xml]$e.ToXml()
    $d = @{}
    $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    Write-Host ("RecordId {0}: OperationType raw = '{1}'" -f $e.RecordId, $d['OperationType'])
}

# --- cleanup ---------------------------------------------------------------
$since3 = (Get-Date).AddSeconds(-3)
Remove-ADUser -Identity $testSam -Confirm:$false
Write-Host ""
Write-Host "test object removed"

Write-Host "RESULT: R1_OPTYPE_OK"
