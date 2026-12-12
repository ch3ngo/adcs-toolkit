<#
2B-07-ca01-alice-archival.ps1
Wave 2B: enroll LAB\alice once in ESC-UserArchival so an archived private key
exists, then prove with certutil -view that the request row carries the KRA
hash (the same value event 4893 logs).

Enrollment is done with Get-Certificate, not certreq: certreq -new on a CMC
archival request blocks on an invisible prompt when it runs in a non-interactive
session (observed: the process sat with no output until the caller timed out),
while Get-Certificate uses the enrollment COM in silent mode and honours the
template's key archival flag. With the template at schema v2 the client builds
a CMC request automatically; -SubjectName is passed because the template asks
the enrollee to supply the subject (msPKI-Certificate-Name-Flag 0x1).

Phase A (administrator): look for an already archived row, prepare a writable
folder and the runner script.
Phase B (as LAB\alice, via CreateProcessWithLogonW): Get-Certificate into the
alice user store, export the certificate, log subject/thumbprint/serial.
Phase C (administrator): dump every request row and the ESC-UserArchival row
that carries a Key Recovery Agent hash.

Re-runnable: if a row for the template already carries a KRA hash, the
enrollment is skipped and only the evidence is regenerated, so a re-run does not
pile up extra archived requests.

Run on CA01 as Administrator.
#>

param(
    [string]$Mac,
    [string]$CAName = 'LAB-CA01-CA',
    [string]$CAHost = 'CA01.lab.local',
    [string]$Template = 'ESC-UserArchival',
    [string]$UserName = 'LAB\alice',
    [string]$Password = 'P@ssw0rd-alice',
    [string]$SubjectName = 'CN=alice',
    [string]$WorkDir = 'C:\lab\kra-alice'
)

$ErrorActionPreference = 'Stop'
$exp = 'C:\lab\export'
New-Item -ItemType Directory -Force -Path $exp, $WorkDir, 'C:\lab\logs' | Out-Null
Write-Host "=== 2B-07-ca01-alice-archival on $env:COMPUTERNAME ==="

# The CertificateTemplate column carries "<OID> <name>" on rows written after
# the template got its OID, so an equality restrict on the name only matches
# the old rows. The whole request table is dumped once and filtered in
# PowerShell instead.
$columns = 'RequestID,Request.RequesterName,CertificateTemplate,Request.Disposition,SerialNumber,Request.KeyRecoveryHashes'

function Get-RequestDump {
    return ((& certutil -config "$CAHost\$CAName" -view -restrict "RequestID>0" -out $columns 2>&1 | ForEach-Object { "$_" }) -join [Environment]::NewLine)
}

function Get-ArchivedRows {
    param([string]$Dump)
    return @(($Dump -split '(?m)^Row \d+:') | Where-Object {
            $_ -match [regex]::Escape($Template) -and $_ -match 'Key Recovery Agent Hashes:\s*"[0-9a-fA-F]{2}'
        })
}

$dump = Get-RequestDump
$archived = Get-ArchivedRows -Dump $dump
if ($archived.Count -gt 0) {
    Write-Host "  an archived row for $Template already exists ($($archived.Count)), skipping enrollment"
} else {
    Write-Host "  no archived row for $Template yet, enrolling $UserName"

    & icacls $WorkDir /grant 'Users:(OI)(CI)M' 2>&1 | Out-Null

    $runner = @'
param([string]$Dir, [string]$Template, [string]$SubjectName)
$logPath = "$Dir\alice-archival.log"
function L { param([string]$m) Add-Content -Path $logPath -Value $m -Encoding UTF8 }
Set-Content -Path $logPath -Value ("whoami: " + (& whoami 2>&1)) -Encoding UTF8
L "start: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
try {
    $r = Get-Certificate -Template $Template -SubjectName $SubjectName -CertStoreLocation Cert:\CurrentUser\My -ErrorAction Stop
    L "status=$($r.Status)"
    if ($r.Certificate) {
        $c = $r.Certificate
        L "subject=$($c.Subject)"
        L "issuer=$($c.Issuer)"
        L "thumbprint=$($c.Thumbprint)"
        L "serial=$($c.SerialNumber)"
        L "notAfter=$($c.NotAfter)"
        L "hasPrivateKey=$($c.HasPrivateKey)"
        Export-Certificate -Cert $c -FilePath "$Dir\alice-archival.cer" -Type CERT | Out-Null
        L "exported=$Dir\alice-archival.cer"
    } else {
        L "no certificate object, requestId=$($r.RequestId) statusMessage=$($r.StatusMessage)"
    }
} catch {
    L "ERROR: $($_.Exception.Message)"
}
L 'RESULT: ALICE_ARCHIVAL_DONE'
'@
    Set-Content -Path "$WorkDir\alice-archival.ps1" -Value $runner -Encoding ASCII

    $logPath = "$WorkDir\alice-archival.log"
    Remove-Item $logPath, "$WorkDir\alice-archival.cer" -ErrorAction SilentlyContinue

    # CreateProcessWithLogonW through Start-Process -Credential. Start-Process
    # -PassThru closes the process handle when a credential is used, so ExitCode
    # is not read; the child writes its own log and that log is the truth.
    $cred = New-Object System.Management.Automation.PSCredential(
        $UserName, (ConvertTo-SecureString $Password -AsPlainText -Force))
    $proc = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
        -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput "$WorkDir\alice-out.txt" -RedirectStandardError "$WorkDir\alice-err.txt" `
        -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
            '-File', "$WorkDir\alice-archival.ps1", '-Dir', $WorkDir, '-Template', $Template, '-SubjectName', $SubjectName)
    Write-Host "  alice process id=$($proc.Id)"

    $deadline = (Get-Date).AddMinutes(4)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 5
        if (Test-Path $logPath) {
            $t = Get-Content $logPath -Raw
            if ($t -match 'RESULT: ALICE_ARCHIVAL_DONE') { break }
        }
    }
    if (-not (Test-Path $logPath)) {
        Write-Host '--- alice stdout ---'
        Get-Content "$WorkDir\alice-out.txt" -ErrorAction SilentlyContinue | Write-Host
        Write-Host '--- alice stderr ---'
        Get-Content "$WorkDir\alice-err.txt" -ErrorAction SilentlyContinue | Write-Host
        throw "alice's archival enrollment produced no log."
    }
    $text = Get-Content $logPath -Raw
    Set-Content -Path "$exp\2B-alice-archival-enroll.txt" -Value $text -Encoding UTF8
    Write-Host $text

    if ($text -notmatch 'status=Issued') {
        throw "The archival request did not report Issued. See C:\lab\export\2B-alice-archival-enroll.txt"
    }
    $dump = Get-RequestDump
    $archived = Get-ArchivedRows -Dump $dump
}

# Full request table, all rows, so the KRA hash column is visible in context.
Set-Content -Path "$exp\2B-kra-ca-view.txt" -Value $dump -Encoding UTF8

$row = $archived | Select-Object -Last 1
if ($row) {
    $block = "Row (ESC-UserArchival, archived):$([Environment]::NewLine)$row"
    Set-Content -Path "$exp\2B-kra-row.txt" -Value $block -Encoding UTF8
    Write-Host $block
} else {
    Set-Content -Path "$exp\2B-kra-row.txt" -Value 'no archived row found' -Encoding UTF8
    Write-Host '  no archived row found'
}

$hasKra = [bool]$row
Write-Host "RESULT: ALICE_ARCHIVAL_DONE archivedKeyColumn=$hasKra"
