<#
2B-06-ca01-kra.ps1
Wave 2B: key archival. Publishes the Key Recovery Agent template, then runs
krarecover/Enable-KeyArchivalLab.ps1 -Execute as LAB\Administrator, which
  - issues a Key Recovery Agent certificate to Administrator,
  - registers it with the CA (legacy KRACertCount / KRACertHash registry path,
    the documented interactive path is certsrv.msc and remains the fallback),
  - creates and publishes ESC-UserArchival (User copy, private key archival).

The tool output is captured with Start-Transcript so a first-run failure is
visible in full. Any fix to the tool is made in the tools folder, not here.

Run on CA01 as LAB\Administrator through 91-start-as-domain.ps1.
#>

param(
    [string]$Mac,
    [string]$CAName = 'LAB-CA01-CA',
    [string]$CAHost = 'CA01.lab.local',
    [string]$KraTemplate = 'Key Recovery Agent',
    [string]$ArchivalTemplate = 'ESC-UserArchival',
    [string]$PfxPassword = 'P@ssw0rd',
    [switch]$SkipTool
)

$ErrorActionPreference = 'Stop'
$exp = 'C:\lab\export'
$work = 'C:\lab\2b'
$toolDir = 'C:\lab\krarecover'
New-Item -ItemType Directory -Force -Path $exp, $work, $toolDir, 'C:\lab\logs' | Out-Null
Write-Host "=== 2B-06-ca01-kra on $env:COMPUTERNAME ==="

function Write-Step { param([string]$m) Write-Host ''; Write-Host ('== {0}' -f $m) -ForegroundColor Cyan }

Write-Step 'Publish the Key Recovery Agent template'
# certutil -SetCATemplates resolves the template by its CN, and the CN has no
# spaces: KeyRecoveryAgent. Passing the display name ('Key Recovery Agent')
# silently publishes nothing, which then fails at enrollment with
# CERTSRV_E_UNSUPPORTED_CERT_TYPE. Both spellings are checked so the evidence
# shows the CN that actually resolves.
$kraCn = 'KeyRecoveryAgent'
$before = (& certutil -config "$CAHost\$CAName" -catemplates 2>&1) -join [Environment]::NewLine
if ($before -match [regex]::Escape("$kraCn`:")) {
    Write-Host "  already published as $kraCn"
} else {
    Write-Host "  publishing $kraCn"
    (& certutil -config "$CAHost\$CAName" -SetCATemplates "+$kraCn" 2>&1) | ForEach-Object { "  $_" }
}
$after = (& certutil -config "$CAHost\$CAName" -catemplates 2>&1) -join [Environment]::NewLine
if ($after -notmatch [regex]::Escape("$kraCn`:")) {
    Write-Host "  $kraCn still not in the published list, retrying with the display name"
    (& certutil -config "$CAHost\$CAName" -SetCATemplates "+$KraTemplate" 2>&1) | ForEach-Object { "  $_" }
    $after = (& certutil -config "$CAHost\$CAName" -catemplates 2>&1) -join [Environment]::NewLine
}
Set-Content -Path "$exp\2B-catemplates-before-kra.txt" -Value $after -Encoding UTF8
Write-Host ("  published check: {0}" -f ($after -match [regex]::Escape("$kraCn`:")))

# The CA caches its published template list in memory. A restart after a new
# publish is what makes the client-side template lookup (and therefore
# Get-Certificate) see it immediately.
Write-Host '  restarting CertSvc so the published list is reloaded'
Restart-Service CertSvc -Force
Start-Sleep -Seconds 5
Write-Host "  CertSvc=$((Get-Service CertSvc).Status)"

Write-Step 'CA KRA state before'
$pre = @()
foreach ($i in @('kracount', 'kraused', 'kra')) {
    $pre += "--- cainfo $i ---"
    $pre += (& certutil -config "$CAHost\$CAName" -CAInfo $i 2>&1 | ForEach-Object { "$_" })
}
foreach ($v in @('KRACertCount', 'KRACertHash', 'KRAFlags')) {
    $pre += "--- getreg CA\$v ---"
    $pre += (& certutil -getreg "CA\$v" 2>&1 | ForEach-Object { "$_" })
}
Set-Content -Path "$exp\2B-kra-baseline.txt" -Value ($pre -join [Environment]::NewLine) -Encoding UTF8
$pre | ForEach-Object { Write-Host "  $_" }

if ($SkipTool) {
    Write-Host 'RESULT: KRA_BASELINE_ONLY'
    return
}

Write-Step 'Enable-KeyArchivalLab.ps1 -Execute'
$toolPath = Join-Path $toolDir 'Enable-KeyArchivalLab.ps1'
if (-not (Test-Path $toolPath)) { throw "Tool script not copied to $toolPath" }

$transcript = "$exp\2B-kra-tool-run.txt"
$pw = ConvertTo-SecureString $PfxPassword -AsPlainText -Force
$ok = $false
$err = ''
Start-Transcript -Path $transcript -Force | Out-Null
try {
    & $toolPath -Execute -AttemptRegistryKra -RestartCa -KraPfxPassword $pw `
        -CaConfig "$CAHost\$CAName" -KraTemplateName $kraCn -ArchivalTemplateName $ArchivalTemplate -EnrollPrincipal 'LAB\alice'
    $ok = $true
} catch {
    $err = $_.Exception.Message
    Write-Host ''
    Write-Host "TOOL FAILED: $err" -ForegroundColor Red
    Write-Host $_.ScriptStackTrace
} finally {
    Stop-Transcript | Out-Null
}

Write-Step 'CA KRA state after'
# The CA keeps the published template list and the template objects in memory.
# A restart after the tool has changed the template shape is what makes the
# next enrollment see schema v2 and the archival requirement.
if ($ok) {
    Restart-Service CertSvc -Force
    Start-Sleep -Seconds 5
    Write-Host "  CertSvc=$((Get-Service CertSvc).Status) (restarted after the template change)"
}
$post = @()
foreach ($i in @('kracount', 'kraused', 'kra')) {
    $post += "--- cainfo $i ---"
    $post += (& certutil -config "$CAHost\$CAName" -CAInfo $i 2>&1 | ForEach-Object { "$_" })
}
foreach ($v in @('KRACertCount', 'KRACertHash', 'KRAFlags')) {
    $post += "--- getreg CA\$v ---"
    $post += (& certutil -getreg "CA\$v" 2>&1 | ForEach-Object { "$_" })
}
$post += '--- catemplates ---'
$post += (& certutil -config "$CAHost\$CAName" -catemplates 2>&1 | ForEach-Object { "$_" })
Set-Content -Path "$exp\2B-kra-after.txt" -Value ($post -join [Environment]::NewLine) -Encoding UTF8
$post | ForEach-Object { Write-Host "  $_" }

# The template object as AD sees it, which is what the archival enrollment uses.
try {
    $rootDse = New-Object System.DirectoryServices.DirectoryEntry('LDAP://RootDSE')
    $cfg = "$($rootDse.Properties['configurationNamingContext'].Value)"
    $tplPath = "LDAP://CN=$ArchivalTemplate,CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
    $t = New-Object System.DirectoryServices.DirectoryEntry($tplPath)
    if (-not $t.Properties['cn'].Value) { throw "template $ArchivalTemplate not found" }
    $tpl = @(
        "DN=$($t.Properties['distinguishedName'].Value)"
        "OID=$($t.Properties['msPKI-Cert-Template-OID'].Value)"
        "Schema=$($t.Properties['msPKI-Template-Schema-Version'].Value)"
        "PrivateKeyFlag=$($t.Properties['msPKI-Private-Key-Flag'].Value)"
        "NameFlag=$($t.Properties['msPKI-Certificate-Name-Flag'].Value)"
        "EnrollFlag=$($t.Properties['msPKI-Enrollment-Flag'].Value)"
        "EKU=$((@($t.Properties['pKIExtendedKeyUsage'].Value)) -join ',')"
        "Revision=$($t.Properties['revision'].Value)"
    )
    Set-Content -Path "$exp\2B-archival-template.txt" -Value ($tpl -join [Environment]::NewLine) -Encoding UTF8
    $tpl | ForEach-Object { Write-Host "  $_" }
} catch {
    Write-Host "  archival template read failed: $($_.Exception.Message)"
    Set-Content -Path "$exp\2B-archival-template.txt" -Value "read failed: $($_.Exception.Message)" -Encoding UTF8
}

if ($ok) {
    Write-Host "RESULT: KRA_SETUP_DONE"
} else {
    Write-Host "RESULT: KRA_SETUP_FAILED error=$err"
}
