<#
r2-02-dc01-ntauth-sacl.ps1
Item 25: put a registry SACL on the DC local NTAuth store key and prove that a
write to it produces Security 4657. Also enables the Registry object-access
audit subcategory (Success + Failure).
Run on DC01.
#>
$ErrorActionPreference = 'Continue'
$out = 'C:\lab\export\r2\02-ntauth-sacl.txt'
New-Item -ItemType Directory -Force -Path (Split-Path $out) | Out-Null
$L = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $L.Add($s); Write-Host $s }

$key = 'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuth\Certificates'
Say ("== host={0} time={1} key={2} ==" -f $env:COMPUTERNAME, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'), $key)
if (-not (Test-Path $key)) { Say 'KEY_ABSENT'; $L -join "`r`n" | Set-Content $out -Encoding UTF8; exit 1 }

Say "`n== audit policy before =="
(auditpol /get /subcategory:"Registry" 2>&1 | Out-String).Trim() | ForEach-Object { Say $_ }

Say "`n== enabling Registry audit (success+failure) =="
(auditpol /set /subcategory:"Registry" /success:enable /failure:enable 2>&1 | Out-String).Trim() | ForEach-Object { Say $_ }
(auditpol /get /subcategory:"Registry" 2>&1 | Out-String).Trim() | ForEach-Object { Say $_ }

Say "`n== SACL before =="
$acl = Get-Acl -Path $key -Audit
Say ("sddl={0}" -f $acl.Sddl)
$acl.Audit | ForEach-Object { Say ("  audit: {0} {1} {2} {3}" -f $_.IdentityReference, $_.RegistryRights, $_.AuditFlags, $_.InheritanceFlags) }

Try {
    $rule = New-Object System.Security.AccessControl.RegistryAuditRule(
        'Everyone',
        [System.Security.AccessControl.RegistryRights]'SetValue, CreateSubKey, Delete, ChangePermissions',
        [System.Security.AccessControl.InheritanceFlags]'ContainerInherit',
        [System.Security.AccessControl.PropagationFlags]'None',
        [System.Security.AccessControl.AuditFlags]'Success, Failure')
    $acl.AddAuditRule($rule)
    Set-Acl -Path $key -AclObject $acl
    Say 'SACL_ADD=OK'
} Catch { Say ("SACL_ADD_FAILED: {0}" -f $_.Exception.Message) }

Say "`n== SACL after =="
$acl2 = Get-Acl -Path $key -Audit
Say ("sddl={0}" -f $acl2.Sddl)
$acl2.Audit | ForEach-Object { Say ("  audit: {0} {1} {2} {3}" -f $_.IdentityReference, $_.RegistryRights, $_.AuditFlags, $_.InheritanceFlags) }

Say "`n== 4657 baseline count =="
$t0 = (Get-Date).AddMinutes(-2)
Say ("4657_in_last_2min={0}" -f @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4657; StartTime=$t0} -ErrorAction SilentlyContinue).Count)

Say "`n== test write: create and delete a dummy subkey under the store =="
$dummy = 'R2SACLTEST' + (Get-Random -Maximum 99999)
Say ("dummy={0}" -f $dummy)
$t1 = Get-Date
reg add "HKLM\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuth\Certificates\$dummy" /v Blob /t REG_BINARY /d 00 /f 2>&1 | Out-String | ForEach-Object { Say $_.Trim() }
Start-Sleep -Seconds 2
reg delete "HKLM\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuth\Certificates\$dummy" /f 2>&1 | Out-String | ForEach-Object { Say $_.Trim() }
Start-Sleep -Seconds 2

Say "`n== 4657 events after the write =="
$ev = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4657; StartTime=$t1.AddSeconds(-5)} -ErrorAction SilentlyContinue)
Say ("count={0}" -f $ev.Count)
foreach ($e in $ev) {
    $x = [xml]$e.ToXml()
    $d = @{}
    foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    Say ("  {0} object={1} value={2} operation={3} process={4}" -f $e.TimeCreated.ToString('HH:mm:ss'), $d['ObjectName'], $d['ObjectValueName'], $d['OperationType'], $d['ProcessName'])
}

Say "`nRESULT: R2_SACL_DONE"
$L -join "`r`n" | Set-Content -Path $out -Encoding UTF8
