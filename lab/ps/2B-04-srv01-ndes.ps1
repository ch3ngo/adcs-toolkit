<#
2B-04-srv01-ndes.ps1
Wave 2B: Network Device Enrollment Service (SCEP) on SRV01 against
LAB-CA01-CA, with LAB\svc-ndes as the service account, then point the three
MSCEP templates at the NDES-Device template.

Steps:
  1. Install the ADCS-Device-Enrollment role service (pulls Web-Server).
  2. Show the cmdlet help so the parameter set in use is on record.
  3. Install-AdcsNetworkDeviceEnrollmentService. If this build insists on
     thumbprints, request an EnrollmentAgentOffline RA certificate and retry.
  4. Record and then set HKLM\SOFTWARE\Microsoft\Cryptography\MSCEP\
     EncryptionTemplate, GeneralPurposeTemplate and SignatureTemplate.
  5. Dump the IIS authentication settings of /certsrv/mscep and
     /certsrv/mscep_admin, then iisreset.

Re-runnable: an existing NDES installation is reported and left in place unless
-Reinstall is passed.

Run as LAB\Administrator through 91-start-as-domain.ps1 (it writes the NDES
objects in AD and enrols the RA certificate from the CA).
#>

param(
    [string]$Mac,
    [string]$CAName = 'LAB-CA01-CA',
    [string]$CAHost = 'CA01.lab.local',
    [string]$ServiceAccount = 'LAB\svc-ndes',
    [string]$ServicePassword = 'P@ssw0rd-svc',
    [string]$TemplateName = 'NDES-Device',
    [switch]$Reinstall
)

$ErrorActionPreference = 'Stop'
Import-Module ServerManager -ErrorAction SilentlyContinue
Import-Module ADCSDeployment -ErrorAction SilentlyContinue

$exp = 'C:\lab\export'
$work = 'C:\lab\2b'
New-Item -ItemType Directory -Force -Path $exp, $work, 'C:\lab\logs' | Out-Null
Write-Host "=== 2B-04-srv01-ndes on $env:COMPUTERNAME ==="

function Save-Evidence {
    param([string]$Name, [string]$Text)
    Set-Content -Path (Join-Path $exp $Name) -Value $Text -Encoding UTF8
    Write-Host ("  evidence: {0}" -f $Name)
}

function Write-Step { param([string]$m) Write-Host ''; Write-Host ('== {0}' -f $m) -ForegroundColor Cyan }

Write-Step 'Role service'
$state = (Get-WindowsFeature ADCS-Device-Enrollment).InstallState
Write-Host "  ADCS-Device-Enrollment: $state"
if ($state -ne 'Installed') {
    $r = Install-WindowsFeature ADCS-Device-Enrollment -IncludeManagementTools
    Write-Host "  installed: success=$($r.Success) restartNeeded=$($r.RestartNeeded)"
    $r.FeatureResult | ForEach-Object { "    {0} = {1}" -f $_.Name, $_.Success } | Write-Host
}
Import-Module ADCSDeployment -ErrorAction Stop
$feat = Get-WindowsFeature ADCS-*,Web-Server | Where-Object { $_.Installed } | ForEach-Object { '{0} = {1}' -f $_.Name, $_.InstallState }
Save-Evidence '2B-srv01-features.txt' ($feat -join [Environment]::NewLine)

Write-Step 'Cmdlet help (parameter set actually available on this build)'
$help = (Get-Help Install-AdcsNetworkDeviceEnrollmentService -Full | Out-String -Width 200)
Save-Evidence '2B-ndes-cmdlet-help.txt' $help
($help -split "`n" | Select-String -Pattern '^\s*-\w' | Select-Object -First 20) | ForEach-Object { $_.ToString().Trim() } | Write-Host

Write-Step 'NDES installation'
# Detected by the MSCEP registry key, not by C:\Windows\System32\certsrv\mscep:
# the role install creates that folder before any configuration exists, so the
# folder alone says nothing.
$mscepKey = 'HKLM:\SOFTWARE\Microsoft\Cryptography\MSCEP'
$ndesConfigured = Test-Path $mscepKey
$mscepPresent = Test-Path 'C:\Windows\System32\certsrv\mscep'
Write-Host "  mscep directory present: $mscepPresent"
Write-Host "  MSCEP registry key present (NDES configured): $ndesConfigured"

$secure = ConvertTo-SecureString $ServicePassword -AsPlainText -Force
$installed = $false
$installLog = @()

# The NDES setup refuses an account that is not in the local IIS_IUSRS group
# (0x80070529 ERROR_MEMBER_NOT_IN_GROUP), even though the service account is a
# domain user with Enroll rights on the template. Add it first.
Write-Step 'IIS_IUSRS membership for the NDES service account'
$iusrs = Get-LocalGroupMember -Group 'IIS_IUSRS' -ErrorAction SilentlyContinue
if ($iusrs -and ($iusrs | Where-Object { $_.Name -like "*$($ServiceAccount.Split('\')[-1])" })) {
    Write-Host "  $ServiceAccount already in IIS_IUSRS"
} else {
    Add-LocalGroupMember -Group 'IIS_IUSRS' -Member $ServiceAccount -ErrorAction Stop
    Write-Host "  added $ServiceAccount to IIS_IUSRS"
}
(Get-LocalGroupMember -Group 'IIS_IUSRS' | ForEach-Object { $_.Name }) | Set-Content -Path "$exp\2B-iis_iusrs.txt" -Encoding UTF8

if ($ndesConfigured -and -not $Reinstall) {
    Write-Host '  NDES is configured already, leaving it alone (use -Reinstall)'
    $installLog += 'already configured (MSCEP key present)'
    $installed = $true
} else {
    # Parameter set on this build: -CAConfig, -ServiceAccountName,
    # -ServiceAccountPassword. There are no thumbprint parameters, the cmdlet
    # requests the RA certificate itself.
    Write-Host "  Install-AdcsNetworkDeviceEnrollmentService -CAConfig $CAHost\$CAName -ServiceAccountName $ServiceAccount"
    $res = Install-AdcsNetworkDeviceEnrollmentService -CAConfig "$CAHost\$CAName" `
        -ServiceAccountName $ServiceAccount -ServiceAccountPassword $secure -Force -ErrorAction Stop
    $installLog += ("result: " + (($res.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ' '))
    $installed = $true
}
Save-Evidence '2B-ndes-install.txt' ($installLog -join [Environment]::NewLine)

if (-not $installed) { throw 'NDES installation did not complete.' }

Write-Step 'MSCEP template registry values'
$names = @('EncryptionTemplate', 'GeneralPurposeTemplate', 'SignatureTemplate')
$reg = @()
if (-not (Test-Path $mscepKey)) { throw "MSCEP registry key not present: $mscepKey" }
foreach ($n in $names) {
    $before = (Get-ItemProperty -Path $mscepKey -Name $n -ErrorAction SilentlyContinue).$n
    $reg += ("{0}: before='{1}'" -f $n, $before)
    Set-ItemProperty -Path $mscepKey -Name $n -Value $TemplateName
    $after = (Get-ItemProperty -Path $mscepKey -Name $n).$n
    $reg += ("{0}: after='{1}'" -f $n, $after)
}
$all = Get-ItemProperty -Path $mscepKey | Select-Object * -ExcludeProperty PS*
$reg += '--- full MSCEP key ---'
$all.PSObject.Properties | ForEach-Object { $reg += ("{0} = {1}" -f $_.Name, $_.Value) }
Save-Evidence '2B-mscep-registry.txt' ($reg -join [Environment]::NewLine)
$reg | ForEach-Object { Write-Host "  $_" }

Write-Step 'IIS authentication settings'
$appcmd = "$env:windir\system32\inetsrv\appcmd.exe"
$iisLines = @()
foreach ($vdir in @('Default Web Site/certsrv/mscep', 'Default Web Site/certsrv/mscep_admin', 'Default Web Site')) {
    $iisLines += "--- $vdir (authentication) ---"
    $iisLines += (& $appcmd list config "$vdir" -section:system.webServer/security/authentication 2>&1 | ForEach-Object { "$_" })
}
$iisLines += '--- applications ---'
$iisLines += (& $appcmd list app 2>&1 | ForEach-Object { "$_" })
Save-Evidence '2B-ndes-iis-auth.txt' ($iisLines -join [Environment]::NewLine)
$iisLines | ForEach-Object { Write-Host "  $_" }

Write-Step 'iisreset'
& iisreset /restart 2>&1 | ForEach-Object { "  $_" }
Start-Sleep -Seconds 5
Write-Host "  W3SVC=$((Get-Service W3SVC).Status)"

$urls = @(
    "http://$env:COMPUTERNAME.lab.local/certsrv/mscep/mscep.dll"
    "http://$env:COMPUTERNAME.lab.local/certsrv/mscep_admin/"
)
$urls | ForEach-Object { Write-Host "  endpoint: $_" }
Write-Host "RESULT: NDES_INSTALLED account=$ServiceAccount templates=$TemplateName"
