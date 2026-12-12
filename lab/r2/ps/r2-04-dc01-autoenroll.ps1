<#
r2-04-dc01-autoenroll.ps1
Item 24: read the current DC autoenrollment policy, then enable the
"Certificate Services Client - Auto-Enrollment" setting in the
Default Domain Controllers Policy GPO, apply it and report the registry state.

  -Action show     read-only (default)
  -Action enable   Set-GPRegistryValue AEPolicy=7 on Default Domain Controllers Policy
  -Action revert   remove the value again
  -Action trigger  certutil -pulse + the CertificateServicesClient scheduled tasks
#>
param([ValidateSet('show','enable','revert','trigger')][string]$Action = 'show')
$ErrorActionPreference = 'Continue'
$out = "C:\lab\export\r2\04-autoenroll-$Action.txt"
New-Item -ItemType Directory -Force -Path (Split-Path $out) | Out-Null
$L = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $L.Add($s); Write-Host $s }

$polKey = 'SOFTWARE\Policies\Microsoft\Cryptography\AutoEnrollment'
$regPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\AutoEnrollment'
$nonPol = 'HKLM:\SOFTWARE\Microsoft\Cryptography\AutoEnrollment'
Say ("== host={0} action={1} time={2} ==" -f $env:COMPUTERNAME, $Action, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))

Say "`n== admx evidence for the policy key =="
$admx = Select-String -Path 'C:\Windows\PolicyDefinitions\*.admx' -Pattern 'AEPolicy' -SimpleMatch -ErrorAction SilentlyContinue
if ($admx) { $admx | ForEach-Object { Say ("{0}:{1}: {2}" -f $_.Filename, $_.LineNumber, $_.Line.Trim()) } } else { Say 'NO_ADMX_HIT' }

Say "`n== policy state before =="
Say ("policy AEPolicy={0}" -f ((Get-ItemProperty $regPath -Name AEPolicy -ErrorAction SilentlyContinue).AEPolicy))
Say ("nonpolicy AEPolicy={0}" -f ((Get-ItemProperty $nonPol -Name AEPolicy -ErrorAction SilentlyContinue).AEPolicy))
try { (Get-GPRegistryValue -Name 'Default Domain Controllers Policy' -Key "HKLM\$polKey" -ErrorAction Stop | Format-List | Out-String).Trim() | ForEach-Object { Say $_ } }
catch { Say ("GPREG_READ: {0}" -f $_.Exception.Message) }

if ($Action -eq 'enable') {
    Say "`n== setting AEPolicy=7 on Default Domain Controllers Policy =="
    try {
        Set-GPRegistryValue -Name 'Default Domain Controllers Policy' -Key "HKLM\$polKey" -ValueName 'AEPolicy' -Type DWord -Value 7 -ErrorAction Stop
        Say 'SET_GPREG=OK'
    } catch { Say ("SET_GPREG_FAILED: {0}" -f $_.Exception.Message) }
    Say "`n== gpupdate /force =="
    (gpupdate /force 2>&1 | Out-String).Trim() | ForEach-Object { Say $_ }
    Say "`n== policy state after =="
    Say ("policy AEPolicy={0}" -f ((Get-ItemProperty $regPath -Name AEPolicy -ErrorAction SilentlyContinue).AEPolicy))
    try { (Get-GPRegistryValue -Name 'Default Domain Controllers Policy' -Key "HKLM\$polKey" -ErrorAction Stop | Format-List | Out-String).Trim() | ForEach-Object { Say $_ } }
    catch { Say ("GPREG_READ: {0}" -f $_.Exception.Message) }
}

if ($Action -eq 'revert') {
    Say "`n== removing the value from the GPO =="
    try { Remove-GPRegistryValue -Name 'Default Domain Controllers Policy' -Key "HKLM\$polKey" -ValueName 'AEPolicy' -ErrorAction Stop; Say 'REMOVE_GPREG=OK' }
    catch { Say ("REMOVE_GPREG_FAILED: {0}" -f $_.Exception.Message) }
    (gpupdate /force 2>&1 | Out-String).Trim() | ForEach-Object { Say $_ }
    Say ("policy AEPolicy={0}" -f ((Get-ItemProperty $regPath -Name AEPolicy -ErrorAction SilentlyContinue).AEPolicy))
}

if ($Action -eq 'trigger') {
    Say "`n== CertPropSvc =="
    Get-Service CertPropSvc | Select-Object Status, StartType | Format-List | Out-String | ForEach-Object { Say $_.Trim() }
    Say "`n== certutil -pulse =="
    (certutil -pulse 2>&1 | Out-String).Trim() | ForEach-Object { Say $_ }
    Say "`n== CertificateServicesClient tasks =="
    Get-ScheduledTask -TaskPath '\Microsoft\Windows\CertificateServicesClient\*' -ErrorAction SilentlyContinue |
      ForEach-Object {
        Say ("START {0}" -f $_.TaskName)
        try { Start-ScheduledTask -TaskPath $_.TaskPath -TaskName $_.TaskName -ErrorAction Stop; Say 'STARTED' }
        catch { Say ("START_FAILED: {0}" -f $_.Exception.Message) }
      }
    Start-Sleep -Seconds 20
    Say "`n== task results =="
    Get-ScheduledTask -TaskPath '\Microsoft\Windows\CertificateServicesClient\*' -ErrorAction SilentlyContinue |
      ForEach-Object { $i = Get-ScheduledTaskInfo -TaskPath $_.TaskPath -TaskName $_.TaskName; Say ("{0} last={1} result=0x{2:X}" -f $_.TaskName, $i.LastRunTime, $i.LastTaskResult) }
}

Say "`nRESULT: R2_AUTOENROLL_$($Action.ToUpper())_DONE"
$L -join "`r`n" | Set-Content -Path $out -Encoding UTF8
