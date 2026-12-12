<#
2B-01-ca01-cep-ces.ps1
Wave 2B: Certificate Enrollment Policy Web Service (CEP) and Certificate
Enrollment Web Service (CES) on CA01, with both Kerberos and
UsernamePassword authentication bindings, behind a CA-issued WebServer
certificate for ca01.lab.local.

Steps:
  1. Install the two role services (ADCS-Enroll-Web-Pol, ADCS-Enroll-Web-Svc).
  2. Obtain a WebServer certificate for ca01.lab.local ISSUED BY LAB-CA01-CA.
     The built-in WebServer template on this build carries
     CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT, so the subject comes from the request.
     If the request submitted by the current (user) identity is refused, the
     same INF is re-run from a SYSTEM scheduled task so the subject is built
     from the CA01 computer account instead.
  3. Install one CEP instance per authentication type and one CES instance per
     authentication type against LAB-CA01-CA, all bound to that certificate.
  4. Register the two CES URLs in the CA's msPKI-Enrollment-Servers attribute
     with certutil -enrollmentServerURL and read the raw attribute back.
  5. Dump the endpoint inventory (IIS apps, bindings, certutil display) into
     C:\lab\export for evidence.

Re-runnable: an existing valid CA-issued WebServer certificate is reused and an
existing CES/CEP virtual directory is not reinstalled.

Run as LAB\Administrator through 91-start-as-domain.ps1 (creating the CES
objects under CN=Enrollment Services needs domain write rights).
#>

param(
    [string]$Mac,
    [string]$CAName = 'LAB-CA01-CA',
    [string]$CAHost = 'CA01.lab.local',
    [string]$CertHost = 'ca01.lab.local',
    [switch]$Reinstall
)

$ErrorActionPreference = 'Stop'
Import-Module ServerManager -ErrorAction SilentlyContinue
Import-Module ADCSDeployment -ErrorAction SilentlyContinue

$work = 'C:\lab\2b'
$exp = 'C:\lab\export'
$logs = 'C:\lab\logs'
New-Item -ItemType Directory -Force -Path $work, $exp, $logs | Out-Null
Write-Host "=== 2B-01-ca01-cep-ces on $env:COMPUTERNAME ==="

function Save-Evidence {
    param([string]$Name, [string]$Text)
    Set-Content -Path (Join-Path $exp $Name) -Value $Text -Encoding UTF8
    Write-Host ("  evidence: {0}" -f $Name)
}

function Write-Step {
    param([string]$Message)
    Write-Host ''
    Write-Host ('== {0}' -f $Message) -ForegroundColor Cyan
}

# ------------------------------------------------------- web server cert ---
function Get-LabWebServerCert {
    Get-ChildItem Cert:\LocalMachine\My | Where-Object {
        $_.HasPrivateKey -and
        $_.Issuer -like "*$CAName*" -and
        $_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.5.5.7.3.1' -and
        $_.NotAfter -gt (Get-Date) -and
        (
            $_.Subject -like "*$CertHost*" -or
            ((($_.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }).Format($false)) -match [regex]::Escape($CertHost))
        )
    } | Sort-Object NotAfter -Descending | Select-Object -First 1
}

$webInf = @"
[Version]
Signature="`$Windows NT`$"

[NewRequest]
Subject = "CN=$CertHost"
KeySpec = 1
KeyLength = 2048
Exportable = TRUE
MachineKeySet = TRUE
PrivateKeyArchive = FALSE
UserProtected = FALSE
UseExistingKeySet = FALSE
ProviderName = "Microsoft RSA SChannel Cryptographic Provider"
ProviderType = 12
RequestType = PKCS10

[RequestAttributes]
CertificateTemplate = WebServer

[Extensions]
2.5.29.17 = "{text}"
_continue_ = "dns=$CertHost&"
"@
Set-Content -Path "$work\webserver.inf" -Value $webInf -Encoding ASCII

function Invoke-WebServerRequest {
    param([string]$Tag, [string]$InfPath, [string]$OutStem)
    $out = @()
    $out += "--- certreq run for $Tag ---"
    $out += (& certreq -new -f $InfPath "$OutStem.req" 2>&1 | ForEach-Object { "$_" })
    $out += "new_exit=$LASTEXITCODE"
    $out += (& certreq -submit -f -config "$CAHost\$CAName" "$OutStem.req" "$OutStem.cer" 2>&1 | ForEach-Object { "$_" })
    $submitCode = $LASTEXITCODE
    $out += "submit_exit=$submitCode"
    if ($submitCode -eq 0) {
        $out += (& certreq -accept "$OutStem.cer" 2>&1 | ForEach-Object { "$_" })
        $out += "accept_exit=$LASTEXITCODE"
    }
    return ($out -join [Environment]::NewLine)
}

# Machine context is the first choice: the CA builds the subject from the CA01
# computer object, so the resulting certificate carries
# SAN dns=ca01.lab.local, dns=CA01 even though WebServer is a schema v1 template
# (the CA ignores request-supplied SANs on v1 templates, EditFlags 0x40000 off).
function Request-AsSystem {
    $sysScript = @'
param([string]$InfPath, [string]$OutStem, [string]$CAConfig)
$out = @()
$out += '--- SYSTEM certreq ---'
$out += (& certreq -new -f $InfPath "$OutStem.req" 2>&1 | ForEach-Object { "$_" })
$out += "new_exit=$LASTEXITCODE"
$out += (& certreq -submit -f -config $CAConfig "$OutStem.req" "$OutStem.cer" 2>&1 | ForEach-Object { "$_" })
$submitCode = $LASTEXITCODE
$out += "submit_exit=$submitCode"
if ($submitCode -eq 0) {
    $out += (& certreq -accept "$OutStem.cer" 2>&1 | ForEach-Object { "$_" })
    $out += "accept_exit=$LASTEXITCODE"
}
$out += 'RESULT: SYSCERT_DONE'
$out -join [Environment]::NewLine | Set-Content -Path "$OutStem.log" -Encoding UTF8
'@
    Set-Content -Path "$work\syscert.ps1" -Value $sysScript -Encoding ASCII
    $taskName = 'Lab2BWebServerCert'
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    $action = New-ScheduledTaskAction -Execute 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
        -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}\syscert.ps1" -InfPath "{0}\webserver.inf" -OutStem "{0}\webserver-sys" -CAConfig "{1}\{2}"' -f $work, $CAHost, $CAName)
    Register-ScheduledTask -TaskName $taskName -Action $action -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask -TaskName $taskName
    $deadline = (Get-Date).AddMinutes(5)
    while ((Get-Date) -lt $deadline -and -not (Test-Path "$work\webserver-sys.log")) { Start-Sleep -Seconds 5 }
    $log = 'SYSTEM task produced no log'
    if (Test-Path "$work\webserver-sys.log") { $log = Get-Content "$work\webserver-sys.log" -Raw }
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    return $log
}

Write-Step 'WebServer certificate for ca01.lab.local (issued by the lab CA)'
$cert = Get-LabWebServerCert
if ($cert) {
    Write-Host "  existing CA-issued server certificate reused: $($cert.Thumbprint) $($cert.Subject)"
} else {
    Write-Host '  requesting as SYSTEM so the subject and SAN come from the CA01 computer object'
    $log = Request-AsSystem
    Write-Host $log
    Save-Evidence '2B-webserver-certreq-system.txt' $log
    $cert = Get-LabWebServerCert

    if (-not $cert) {
        Write-Host '  SYSTEM request did not produce a usable certificate, retrying as the current identity'
        $log = Invoke-WebServerRequest -Tag 'user' -InfPath "$work\webserver.inf" -OutStem "$work\webserver-user"
        Write-Host $log
        Save-Evidence '2B-webserver-certreq-user.txt' $log
        $cert = Get-LabWebServerCert
    }
}

if (-not $cert) {
    throw "No CA-issued WebServer certificate for $CertHost was found in LocalMachine\My."
}

$san = ($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }).Format($false)
Write-Host "  using thumbprint=$($cert.Thumbprint)"
Write-Host "  subject=$($cert.Subject) issuer=$($cert.Issuer) notAfter=$($cert.NotAfter)"
Write-Host "  san=$san"
$certDump = @(
    "thumbprint=$($cert.Thumbprint)"
    "subject=$($cert.Subject)"
    "issuer=$($cert.Issuer)"
    "notAfter=$($cert.NotAfter)"
    "san=$san"
    "eku=$((($cert.EnhancedKeyUsageList) | ForEach-Object { $_.FriendlyName + '(' + $_.ObjectId + ')' }) -join ', ')"
)
Save-Evidence '2B-webserver-cert.txt' ($certDump -join [Environment]::NewLine)
$thumb = $cert.Thumbprint

# --------------------------------------------------------------- features ---
Write-Step 'Role services'
foreach ($feature in @('ADCS-Enroll-Web-Pol', 'ADCS-Enroll-Web-Svc')) {
    $state = (Get-WindowsFeature $feature).InstallState
    Write-Host ("  {0}: {1}" -f $feature, $state)
    if ($state -ne 'Installed') {
        $r = Install-WindowsFeature $feature -IncludeManagementTools
        Write-Host ("  installed {0}: success={1} restart={2}" -f $feature, $r.Success, $r.RestartNeeded)
    }
}
$featState = Get-WindowsFeature ADCS-*,Web-Server | Where-Object { $_.Installed } |
    ForEach-Object { '{0} = {1}' -f $_.Name, $_.InstallState }
Save-Evidence '2B-ca01-features.txt' ($featState -join [Environment]::NewLine)

# ------------------------------------------------------------ CEP and CES ---
function Test-WebApp {
    param([string]$Path)
    return [bool](Get-WebApplication -Site 'Default Web Site' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -eq "/$Path" })
}

# The ADCS deployment cmdlets do not all return the same result object: the CA
# install returns ExitCode, the CEP/CES installs return a *ServiceResult with
# Status. Dumping the object instead of expanding one property keeps both
# working and leaves the real result in the log.
function Show-AdcsResult {
    param($Result)
    if ($null -eq $Result) { Write-Host '  result: <null>'; return }
    $props = @()
    foreach ($p in $Result.PSObject.Properties) {
        if ($p.Name -in @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')) { continue }
        $props += ("{0}={1}" -f $p.Name, $p.Value)
    }
    Write-Host ("  result: {0}" -f ($props -join ' '))
}

Write-Step 'CEP (ADPolicyProvider_CEP_Kerberos)'
if ($Reinstall -or -not (Test-WebApp 'ADPolicyProvider_CEP_Kerberos')) {
    $r = Install-AdcsEnrollmentPolicyWebService -AuthenticationType Kerberos -SSLCertThumbprint $thumb -Force -ErrorAction Stop
    Show-AdcsResult $r
} else {
    Write-Host '  already installed, leaving it alone (use -Reinstall to redo)'
}

Write-Step 'CEP (ADPolicyProvider_CEP_UsernamePassword)'
if ($Reinstall -or -not (Test-WebApp 'ADPolicyProvider_CEP_UsernamePassword')) {
    $r = Install-AdcsEnrollmentPolicyWebService -AuthenticationType UserName -SSLCertThumbprint $thumb -Force -ErrorAction Stop
    Show-AdcsResult $r
} else {
    Write-Host '  already installed, leaving it alone (use -Reinstall to redo)'
}

Write-Step "CES ($CAName`_CES_Kerberos)"
if ($Reinstall -or -not (Test-WebApp "$CAName`_CES_Kerberos")) {
    $r = Install-AdcsEnrollmentWebService -CAConfig "$CAHost\$CAName" -AuthenticationType Kerberos -SSLCertThumbprint $thumb -Force -ErrorAction Stop
    Show-AdcsResult $r
} else {
    Write-Host '  already installed, leaving it alone (use -Reinstall to redo)'
}

Write-Step "CES ($CAName`_CES_UsernamePassword)"
if ($Reinstall -or -not (Test-WebApp "$CAName`_CES_UsernamePassword")) {
    $r = Install-AdcsEnrollmentWebService -CAConfig "$CAHost\$CAName" -AuthenticationType UserName -SSLCertThumbprint $thumb -Force -ErrorAction Stop
    Show-AdcsResult $r
} else {
    Write-Host '  already installed, leaving it alone (use -Reinstall to redo)'
}

# ------------------------------------------------------------ URL register ---
Write-Step 'Register the CES URLs in msPKI-Enrollment-Servers'
$cesKerberosUrl = "https://$CertHost/$CAName`_CES_Kerberos/service.svc/CES"
$cesUserPassUrl = "https://$CertHost/$CAName`_CES_UsernamePassword/service.svc/CES"

$currentUrls = (& certutil -config "$CAHost\$CAName" -enrollmentServerURL 2>&1 | ForEach-Object { "$_" }) -join [Environment]::NewLine
Write-Host $currentUrls

foreach ($entry in @(
        @{ Url = $cesKerberosUrl; Auth = 'Kerberos' },
        @{ Url = $cesUserPassUrl; Auth = 'UserName' })) {
    if ($currentUrls -match [regex]::Escape($entry.Url)) {
        Write-Host ("  already registered: {0}" -f $entry.Url)
        continue
    }
    Write-Host ("  adding {0} ({1})" -f $entry.Url, $entry.Auth)
    $out = & certutil -config "$CAHost\$CAName" -enrollmentServerURL $entry.Url add $entry.Auth 2>&1
    $out | ForEach-Object { "    $_" }
    Write-Host "    exit=$LASTEXITCODE"
}

Start-Sleep -Seconds 3
$afterUrls = (& certutil -config "$CAHost\$CAName" -enrollmentServerURL 2>&1 | ForEach-Object { "$_" }) -join [Environment]::NewLine
Save-Evidence '2B-enrollmentServerURL.txt' $afterUrls

# Raw attribute value, as the matrix must quote it exactly. CA01 has no RSAT,
# so RootDSE is read through System.DirectoryServices instead of Get-ADRootDSE.
try {
    $rootDse = New-Object System.DirectoryServices.DirectoryEntry('LDAP://RootDSE')
    $cfg = "$($rootDse.Properties['configurationNamingContext'].Value)"
    $path = "LDAP://CN=$CAName,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"
    $svc = New-Object System.DirectoryServices.DirectoryEntry($path)
    $raw = @()
    $raw += "DN=$($svc.Properties['distinguishedName'].Value)"
    $raw += "dNSHostName=$($svc.Properties['dNSHostName'].Value)"
    $vals = @($svc.Properties['msPKI-Enrollment-Servers'].Value)
    $i = 0
    foreach ($v in $vals) {
        $i++
        $raw += ("msPKI-Enrollment-Servers[{0}]={1}" -f $i, ($v -replace "`r", '\r' -replace "`n", '\n' -replace "`t", '\t'))
        $raw += ("  decoded: {0}" -f (($v -split "[`r`n,]+" | Where-Object { $_ }) -join ' | '))
    }
    $raw += "published templates: " + (($svc.Properties['certificateTemplates'].Value) -join ',')
    Save-Evidence '2B-msPKI-Enrollment-Servers.txt' ($raw -join [Environment]::NewLine)
    $raw | ForEach-Object { Write-Host "  $_" }
} catch {
    Write-Host "  attribute read failed: $($_.Exception.Message)"
    Save-Evidence '2B-msPKI-Enrollment-Servers.txt' "read failed: $($_.Exception.Message)"
}

# --------------------------------------------------------------- Kerberos SPN ---
# The Kerberos binding needs HTTP/<host> registered on the CA01 computer
# account. The installer normally does it; this checks and repairs it so a
# re-run on a rebuilt guest still produces a working SPN.
Write-Step "Service principal names on $env:COMPUTERNAME"
$spnOut = (& setspn -L $env:COMPUTERNAME 2>&1 | ForEach-Object { "$_" }) -join [Environment]::NewLine
Write-Host $spnOut
foreach ($spn in @("HTTP/$CertHost", "HTTP/$($env:COMPUTERNAME)")) {
    if ($spnOut -notmatch [regex]::Escape($spn)) {
        Write-Host ("  missing {0}, adding" -f $spn)
        (& setspn -S $spn $env:COMPUTERNAME 2>&1) | ForEach-Object { "    $_" }
    } else {
        Write-Host ("  present: {0}" -f $spn)
    }
}
$spnAfter = (& setspn -L $env:COMPUTERNAME 2>&1 | ForEach-Object { "$_" }) -join [Environment]::NewLine
Save-Evidence '2B-spn.txt' $spnAfter

# ---------------------------------------------------------------- inventory ---
Write-Step 'Endpoint inventory'
$apps = Get-WebApplication -Site 'Default Web Site' | Select-Object Path, PhysicalPath, ApplicationPool
$bindings = Get-WebBinding | Select-Object protocol, bindingInformation, certificateHash
$inv = @()
$inv += '--- Get-WebApplication ---'
$inv += ($apps | Format-Table -AutoSize | Out-String -Width 300)
$inv += '--- Get-WebBinding ---'
$inv += ($bindings | Format-Table -AutoSize | Out-String -Width 300)
$inv += '--- cesmap-relevant URLs ---'
$inv += $cesKerberosUrl
$inv += $cesUserPassUrl
$inv += "https://$CertHost/ADPolicyProvider_CEP_Kerberos/service.svc/CEP"
$inv += "https://$CertHost/ADPolicyProvider_CEP_UsernamePassword/service.svc/CEP"
Save-Evidence '2B-endpoints.txt' ($inv -join [Environment]::NewLine)
$inv | ForEach-Object { Write-Host $_ }

Write-Host ''
Write-Host "RESULT: CEP_CES_DONE kerberos=$cesKerberosUrl userpass=$cesUserPassUrl thumb=$thumb"
