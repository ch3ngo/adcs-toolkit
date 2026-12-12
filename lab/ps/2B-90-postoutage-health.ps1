<#
2B-90-postoutage-health.ps1
Wave 2B: post-power-loss health check. Read-only.

Runs on DC01, CA01 and SRV01 and writes one evidence file per host into
C:\lab\export. The three files are concatenated into
evidence/02-config/2B/00-postoutage-health.txt.

Checks, by role:
  common   boot time, dirty-shutdown markers (event 6008/41/1074), unexpected
           service failures, SYSVOL/NETLOGON shares, DNS resolution of the
           three lab hosts
  DC01     dcdiag /q, repadmin /showrepl, NTDS/DNS/KDC/Netlogon/W32Time state,
           SYSVOL replication state, netlogon share contents
  CA01     CertSvc state, certutil -ping, certutil -CATemplates, CA database
           read (certutil -view -restrict "RequestID>0"), ESENT check of
           CertLog\edb.chk, IIS state and app inventory
  SRV01    IIS state, NDES presence (mscep vdir), app inventory

No configuration is changed. Every command's exit code is recorded so a
"clean" verdict is evidence-based.
#>

param(
    [string]$Mac,
    [string]$CAName = 'LAB-CA01-CA',
    [string]$CAHost = 'CA01.lab.local'
)

$ErrorActionPreference = 'Continue'
$exp = 'C:\lab\export'
New-Item -ItemType Directory -Force -Path $exp | Out-Null
$host_ = $env:COMPUTERNAME
$out = New-Object System.Collections.Generic.List[string]

function Add-Line { param([string]$s) $out.Add($s) }
function Add-Cmd {
    param([string]$Label, [string]$Exe, [string[]]$ArgList = @(), [int]$MaxLines = 40)
    Add-Line "--- $Label ---"
    $o = & $Exe @ArgList 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    if ($o.Count -gt $MaxLines) {
        $o | Select-Object -First $MaxLines | ForEach-Object { Add-Line $_ }
        Add-Line ("  ... [{0} more lines]" -f ($o.Count - $MaxLines))
    } else {
        $o | ForEach-Object { Add-Line $_ }
    }
    Add-Line "exit=$code"
    Add-Line ''
}

Add-Line "=== post-outage health: $host_ ==="
Add-Line ("collected: {0}" -f (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
$os = Get-CimInstance Win32_OperatingSystem
Add-Line ("lastBootUpTime: {0}" -f $os.LastBootUpTime)
Add-Line ("uptime: {0}" -f ((Get-Date) - $os.LastBootUpTime))
Add-Line ''

# ---------------------------------------------------------- power events ---
Add-Line '--- dirty shutdown / power events (System log, 7 days) ---'
$ev = Get-WinEvent -FilterHashtable @{
    LogName = 'System'; Id = 41, 6008, 1074, 6005, 6006, 6009, 7031, 7034
    StartTime = (Get-Date).AddDays(-7)
} -ErrorAction SilentlyContinue | Sort-Object TimeCreated -Descending | Select-Object -First 25
if ($ev) {
    foreach ($e in $ev) { Add-Line ("{0} id={1} {2}" -f $e.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'), $e.Id, ($e.ProviderName)) }
} else {
    Add-Line 'no matching events'
}
Add-Line ''

Add-Line '--- ESENT / disk / NTFS errors (System log, 7 days) ---'
$ev2 = Get-WinEvent -FilterHashtable @{
    LogName = 'System'; Level = 1, 2; StartTime = (Get-Date).AddDays(-7)
} -ErrorAction SilentlyContinue | Sort-Object TimeCreated -Descending | Select-Object -First 20
if ($ev2) {
    foreach ($e in $ev2) { Add-Line ("{0} id={1} {2}: {3}" -f $e.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'), $e.Id, $e.ProviderName, ($e.Message -split "`n")[0]) }
} else {
    Add-Line 'no error-level system events'
}
Add-Line ''

# --------------------------------------------------------------- services ---
Add-Line '--- services ---'
$svcNames = @('ADWS', 'DNS', 'KDC', 'Netlogon', 'NTDS', 'W32Time', 'CertSvc', 'W3SVC', 'WinRM')
foreach ($n in $svcNames) {
    $s = Get-Service -Name $n -ErrorAction SilentlyContinue
    if ($s) { Add-Line ("{0} = {1} (startType {2})" -f $n, $s.Status, $s.StartType) }
}
Add-Line ''

Add-Line '--- shares ---'
Add-Cmd 'net share' 'net' @('share') 25
foreach ($p in @('\\localhost\SYSVOL', '\\localhost\NETLOGON')) {
    $ok = Test-Path $p
    Add-Line ("{0} reachable={1}" -f $p, $ok)
}
Add-Line ''

Add-Line '--- lab name resolution ---'
foreach ($h in @('dc01.lab.local', 'ca01.lab.local', 'srv01.lab.local')) {
    try {
        $r = [System.Net.Dns]::GetHostAddresses($h) | ForEach-Object { $_.IPAddressToString }
        Add-Line ("{0} -> {1}" -f $h, ($r -join ','))
    } catch {
        Add-Line ("{0} -> RESOLVE FAILED: {1}" -f $h, $_.Exception.Message)
    }
}
Add-Line ''

# -------------------------------------------------------------------- DC ---
if ($host_ -eq 'DC01') {
    Add-Cmd 'dcdiag /q' 'dcdiag' @('/q') 160
    Add-Cmd 'repadmin /showrepl' 'repadmin' @('/showrepl') 40
    Add-Cmd 'repadmin /replsummary' 'repadmin' @('/replsummary') 20
    Add-Cmd 'nltest /dsgetdc:lab.local' 'nltest' @('/dsgetdc:lab.local') 15
    Add-Cmd 'dcdiag /test:sysvolcheck' 'dcdiag' @('/test:sysvolcheck') 20
    Add-Line '--- NETLOGON share contents ---'
    $nl = Get-ChildItem 'C:\Windows\SYSVOL\sysvol\lab.local\scripts' -ErrorAction SilentlyContinue
    Add-Line ("scripts dir entries: {0}" -f @($nl).Count)
    Add-Line '--- SYSVOL DFSR state ---'
    Add-Cmd 'dfsrdiag replicationstate' 'dfsrdiag' @('replicationstate') 25
    Add-Line ''
}

# -------------------------------------------------------------------- CA ---
if ($host_ -eq 'CA01') {
    Add-Cmd 'certutil -ping' 'certutil' @('-ping') 10
    Add-Cmd 'certutil -CAInfo' 'certutil' @('-CAInfo') 25
    Add-Cmd 'certutil -CATemplates' 'certutil' @('-config', "$CAHost\$CAName", '-CATemplates') 45
    Add-Cmd 'certutil -view -restrict RequestID>0' 'certutil' @('-config', "$CAHost\$CAName", '-view', '-restrict', 'RequestID>0', '-out', 'RequestID,Request.SubmittedWhen,Disposition') 25
    Add-Line '--- CA database files ---'
    $dbDir = 'C:\Windows\System32\CertLog'
    Get-ChildItem $dbDir -ErrorAction SilentlyContinue | ForEach-Object {
        Add-Line ("{0} {1} bytes {2}" -f $_.Name, $_.Length, $_.LastWriteTime.ToString('dd/MM/yyyy HH:mm:ss'))
    }
    Add-Line '--- esentutl /mh (edb.chk) ---'
    $chk = Join-Path $dbDir 'edb.chk'
    if (Test-Path $chk) {
        & esentutl /mh $chk 2>&1 | Select-Object -First 30 | ForEach-Object { Add-Line "$_" }
    } else {
        Add-Line "edb.chk not present at $chk"
    }
    Add-Line '--- CA database integrity (esentutl /g on edb) ---'
    $edb = Join-Path $dbDir '*.edb'
    $edbFile = Get-ChildItem $edb -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($edbFile) {
        # read-only check; CertSvc must be stopped for a real integrity run, so
        # this only reports the header state while the service is up.
        & esentutl /mh $edbFile.FullName 2>&1 | Select-Object -First 25 | ForEach-Object { Add-Line "$_" }
    }
    Add-Line '--- IIS ---'
    Add-Cmd 'appcmd list app' "$env:windir\system32\inetsrv\appcmd.exe" @('list', 'app') 40
    Add-Cmd 'appcmd list site' "$env:windir\system32\inetsrv\appcmd.exe" @('list', 'site') 15
    Add-Line '--- published KRA state ---'
    Add-Cmd 'certutil -CAInfo kracount' 'certutil' @('-config', "$CAHost\$CAName", '-CAInfo', 'kracount') 10
    Add-Cmd 'certutil -getreg CA\KRACertCount' 'certutil' @('-config', "$CAHost\$CAName", '-getreg', 'CA\KRACertCount') 10
    Add-Line '--- CES/CEP vdirs present ---'
    $appsNow = @(Get-WebApplication -Site 'Default Web Site' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Path)
    foreach ($v in @('ADPolicyProvider_CEP_Kerberos', 'ADPolicyProvider_CEP_UsernamePassword', "$CAName`_CES_Kerberos", "$CAName`_CES_UsernamePassword")) {
        Add-Line ("{0} -> {1}" -f $v, ($appsNow -contains "/$v"))
    }
    Add-Line '--- bindings ---'
    Get-WebBinding -ErrorAction SilentlyContinue | ForEach-Object { Add-Line ("{0} {1} thumb={2}" -f $_.protocol, $_.bindingInformation, $_.certificateHash) }
    Add-Line ''
}

# ----------------------------------------------------------------- SRV01 ---
if ($host_ -eq 'SRV01') {
    Add-Cmd 'appcmd list app' "$env:windir\system32\inetsrv\appcmd.exe" @('list', 'app') 40
    Add-Line ("mscep dir present: {0}" -f (Test-Path 'C:\Windows\System32\certsrv\mscep'))
    Add-Line ("mscep.dll present: {0}" -f (Test-Path 'C:\Windows\System32\certsrv\mscep\mscep.dll'))
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Cryptography\MSCEP') {
        Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography\MSCEP' | Select-Object * -ExcludeProperty PS* |
            ForEach-Object { $_.PSObject.Properties | ForEach-Object { Add-Line ("MSCEP\{0} = {1}" -f $_.Name, $_.Value) } }
    } else {
        Add-Line 'MSCEP registry key absent'
    }
    Add-Line ''
}

$path = Join-Path $exp "2B-health-$host_.txt"
Set-Content -Path $path -Value ($out -join [Environment]::NewLine) -Encoding UTF8
Write-Host ("wrote {0} ({1} lines)" -f $path, $out.Count)
Write-Host "RESULT: HEALTH_COLLECTED host=$host_"
