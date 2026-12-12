<#
2C-37-ca01-backup-and-prepare.ps1
Wave 2C-rest: insurance before any further servicing work on CA01.

Takes the CA private-key backup that the fix plan (step 6, last resort) requires
and that no script in the lab has ever taken, exports the CertSvc configuration,
backs up the IIS configuration, writes the template list, expands the CU CABs onto
C: for offline servicing, and sets the one-time WinRE boot.

Writes C:\lab\export\2C-ca01-backup.txt

The backup password is fixed for the lab; it is the same account password family
already documented in lab-manifest.md and never leaves this isolated VM.
#>

param(
    [string]$BackupDir = 'C:\lab\cabackup',
    [string]$Password = 'P@ssw0rd',
    [string]$Kb = 'KB5013944',
    [string]$Msu = 'windows10.0-kb5013944-x64_20608dabb24a1b32c1b08edd2de658db952f9fa7.msu',
    [switch]$BootToRecovery
)

$ErrorActionPreference = 'Continue'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
function Section { param([string]$s) Say ''; Say "=== $s ===" }
New-Item -ItemType Directory -Force -Path 'C:\lab\export', $BackupDir | Out-Null

Section 'HOST'
Say ("host={0} time={1}" -f $env:COMPUTERNAME, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Say ("ubr={0}" -f (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)
Say ("certsvc={0}" -f (Get-Service CertSvc).Status)

Section 'CA ROLE BACKUP'
$pw = ConvertTo-SecureString -String $Password -AsPlainText -Force
try {
    Backup-CARoleService -Path $BackupDir -Password $pw -ErrorAction Stop
    Say 'Backup-CARoleService=OK'
} catch {
    Say ("Backup-CARoleService=FAIL {0}" -f $_.Exception.Message)
}
Get-ChildItem $BackupDir -ErrorAction SilentlyContinue | ForEach-Object {
    Say ("{0} size_mb={1:N2}" -f $_.Name, ($_.Length/1MB))
}

Section 'CERTSVC REGISTRY EXPORT'
& reg.exe export 'HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration' (Join-Path $BackupDir 'certsvc-config.reg') /y 2>&1 | ForEach-Object { Say ("| " + $_) }
Say ("reg_file={0}" -f (Test-Path (Join-Path $BackupDir 'certsvc-config.reg')))

Section 'IIS CONFIG BACKUP'
& "$env:windir\System32\inetsrv\appcmd.exe" add backup pre-rebuild 2>&1 | ForEach-Object { Say ("| " + $_) }

Section 'TEMPLATE LIST AND CA CERT'
& certutil.exe -CATemplates 2>&1 | Out-File -FilePath (Join-Path $BackupDir 'catemplates.txt') -Encoding utf8
& certutil.exe -ca.cert (Join-Path $BackupDir 'ca.cer') 2>&1 | ForEach-Object { Say ("| " + $_) }
Say ("catemplates_lines={0} ca_cer={1}" -f (@(Get-Content (Join-Path $BackupDir 'catemplates.txt')).Count), (Test-Path (Join-Path $BackupDir 'ca.cer')))

Section 'EXPAND CU CABS'
$msuPath = Join-Path 'C:\lab\updates' $Msu
$expandDir = "C:\lab\updates\expand-$Kb"
New-Item -ItemType Directory -Force -Path $expandDir, 'C:\scratch', 'C:\lab\logs' | Out-Null
if (Test-Path $msuPath) {
    & "$env:SystemRoot\System32\expand.exe" -F:* $msuPath $expandDir | Out-Null
    Say ("expand_exit={0}" -f $LASTEXITCODE)
} else { Say "msu_missing=$msuPath" }
Get-ChildItem $expandDir -ErrorAction SilentlyContinue |
    ForEach-Object { Say ("{0} size_mb={1:N1}" -f $_.Name, ($_.Length/1MB)) }

Section 'DISK'
Get-PSDrive C | ForEach-Object { Say ("C_free_gb={0:N1}" -f ($_.Free/1GB)) }

Section 'SECURING CHANNEL'
Say ("Test-ComputerSecureChannel={0}" -f (Test-ComputerSecureChannel -ErrorAction SilentlyContinue))

if ($BootToRecovery) {
    Section 'BOOT TO RECOVERY'
    & reagentc.exe /boottore 2>&1 | ForEach-Object { Say ("| " + $_) }
}

$report | Set-Content -Path 'C:\lab\export\2C-ca01-backup.txt' -Encoding UTF8
Say 'WROTE C:\lab\export\2C-ca01-backup.txt'
