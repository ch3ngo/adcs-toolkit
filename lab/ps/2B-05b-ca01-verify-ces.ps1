<#
2B-05b-ca01-verify-ces.ps1
Wave 2B: prove the CES issues a User certificate for LAB\alice from a domain
client. Runs on CA01 (a domain member) and inside:

  Phase A  writable folder, request INF (template User).
  Phase B  the same steps as LAB\alice through CreateProcessWithLogonW:
             LDAP template lookup (certreq -new needs it; a local-account token
             cannot do LDAP, which is why certreq prompts "Template not found"
             and hangs on SRV01)
             certreq -new
             certreq -submit -config <CES Kerberos URL>
             certutil -dump of the issued certificate
  Phase C  read the log, export the evidence, report.

Run on CA01 as Administrator.
#>

param(
    [string]$Mac,
    [string]$CesUrl = 'https://ca01.lab.local/LAB-CA01-CA_CES_Kerberos/service.svc/CES',
    [string]$Template = 'User',
    [string]$UserName = 'LAB\alice',
    [string]$Password = 'P@ssw0rd-alice',
    [string]$WorkDir = 'C:\lab\alice-ces'
)

$ErrorActionPreference = 'Stop'
$exp = 'C:\lab\export'
New-Item -ItemType Directory -Force -Path $exp, $WorkDir, 'C:\lab\logs' | Out-Null
Write-Host "=== 2B-05b-ca01-verify-ces on $env:COMPUTERNAME ==="
Write-Host "  CES URL: $CesUrl  template: $Template  user: $UserName"

& icacls $WorkDir /grant 'Users:(OI)(CI)M' 2>&1 | Out-Null

$inf = @"
[Version]
Signature="`$Windows NT`$"

[NewRequest]
Subject = "CN=alice"
KeySpec = 1
KeyLength = 2048
Exportable = TRUE
MachineKeySet = FALSE
ProviderName = "Microsoft RSA SChannel Cryptographic Provider"
ProviderType = 12
RequestType = PKCS10

[RequestAttributes]
CertificateTemplate = $Template
"@
Set-Content -Path "$WorkDir\alice-user.inf" -Value $inf -Encoding ASCII

$runner = @'
param([string]$Dir, [string]$Url, [string]$Template)
$logPath = "$Dir\alice-ces.log"
function L { param([string]$m) Add-Content -Path $logPath -Value $m -Encoding UTF8 }
Set-Content -Path $logPath -Value ("whoami: " + (& whoami 2>&1)) -Encoding UTF8
L "start: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
try {
    $e = New-Object System.DirectoryServices.DirectoryEntry('LDAP://CN=User,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local')
    L ("ldap_template_cn=" + $e.Properties['cn'].Value)
} catch { L ("ldap_error=" + $_.Exception.Message) }

L '--- certreq -new ---'
$o = & certreq -new -f "$Dir\alice-user.inf" "$Dir\alice-ces.req" 2>&1
L ($o -join "`n")
L "new_exit=$LASTEXITCODE"

L '--- certreq -submit against the CES URL (-kerberos) ---'
# -kerberos is required: without it certreq hangs on an invisible credential
# / certificate-selection dialog instead of using the caller's Kerberos ticket.
$o = & certreq -submit -f -kerberos -config $Url "$Dir\alice-ces.req" "$Dir\alice-ces.cer" 2>&1
L ($o -join "`n")
L "submit_exit=$LASTEXITCODE"

if (Test-Path "$Dir\alice-ces.cer") {
    L '--- certutil -dump ---'
    (& certutil -dump "$Dir\alice-ces.cer" 2>&1) | ForEach-Object { L "$_" }
    $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2("$Dir\alice-ces.cer")
    L "subject=$($c.Subject)"
    L "issuer=$($c.Issuer)"
    L "san=$((($c.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }).Format($false)))"
    L "notAfter=$($c.NotAfter)"
    L "thumbprint=$($c.Thumbprint)"
}
L 'RESULT: ALICE_CES_DONE'
'@
Set-Content -Path "$WorkDir\alice-ces.ps1" -Value $runner -Encoding ASCII

$logPath = "$WorkDir\alice-ces.log"
Remove-Item $logPath, "$WorkDir\alice-ces.cer" -ErrorAction SilentlyContinue

$cred = New-Object System.Management.Automation.PSCredential(
    $UserName, (ConvertTo-SecureString $Password -AsPlainText -Force))
$proc = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
    -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput "$WorkDir\alice-out.txt" -RedirectStandardError "$WorkDir\alice-err.txt" `
    -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', "$WorkDir\alice-ces.ps1", '-Dir', $WorkDir, '-Url', $CesUrl, '-Template', $Template)
Write-Host "  alice process id=$($proc.Id)"

$deadline = (Get-Date).AddMinutes(4)
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 5
    if (Test-Path $logPath) {
        if ((Get-Content $logPath -Raw) -match 'RESULT: ALICE_CES_DONE') { break }
    }
}
if (-not (Test-Path $logPath)) {
    Write-Host '--- alice stdout ---'
    Get-Content "$WorkDir\alice-out.txt" -ErrorAction SilentlyContinue | Write-Host
    Write-Host '--- alice stderr ---'
    Get-Content "$WorkDir\alice-err.txt" -ErrorAction SilentlyContinue | Write-Host
    # certreq survives the child if it is stuck on a prompt; kill it so the
    # next run is not blocked by a stranded process.
    Get-Process certreq -ErrorAction SilentlyContinue | Stop-Process -Force
    throw "alice's CES enrollment produced no log."
}
$text = Get-Content $logPath -Raw
Set-Content -Path "$exp\2B-ces-alice-enroll.txt" -Value $text -Encoding UTF8
Write-Host $text

$issued = ($text -match 'submit_exit=0') -and ($text -match 'Issued')
Write-Host "RESULT: CES_VERIFIED issued=$issued url=$CesUrl"
