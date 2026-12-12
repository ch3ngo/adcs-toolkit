<#
2B-05-srv01-verify-ces.ps1
Wave 2B: prove the CES issues certificates to a domain user, from SRV01, as
LAB\alice, over both registered endpoints.

  attempt 1  CEP Kerberos          Get-Certificate -Url <ADPolicyProvider_CEP_Kerberos/...>
             (the policy points at the CES Kerberos endpoint registered in
              msPKI-Enrollment-Servers, so this exercises CEP + CES)
  attempt 2  CEP UsernamePassword  Get-Certificate -Url <..._UsernamePassword/...> -Credential
  attempt 3  CES Kerberos direct   certreq -submit -config <..._CES_Kerberos/...>, only if
             the first two fail, run in a job with a hard timeout because
             certreq can block on an invisible credential prompt in a
             non-interactive session (observed on the first 2B run: 180 s with
             no output, no certificate).

Each attempt runs in a job with its own timeout so one wedged call cannot hang
the whole verification. The runner is started as LAB\alice with
CreateProcessWithLogonW (Start-Process -Credential), which gives the process a
real interactive logon and therefore a Kerberos ticket for the CES SPN.

Phase C dumps the CA request rows for the template so the CES-issued request is
visible on the CA side too.

Re-runnable.

Run on SRV01 as Administrator.
#>

param(
    [string]$Mac,
    [string]$KerberosUrl = 'https://ca01.lab.local/LAB-CA01-CA_CES_Kerberos/service.svc/CES',
    [string]$UserPassUrl = 'https://ca01.lab.local/LAB-CA01-CA_CES_UsernamePassword/service.svc/CES',
    [string]$CepKerberosUrl = 'https://ca01.lab.local/ADPolicyProvider_CEP_Kerberos/service.svc/CEP',
    [string]$CepUserPassUrl = 'https://ca01.lab.local/ADPolicyProvider_CEP_UsernamePassword/service.svc/CEP',
    [string]$CAName = 'LAB-CA01-CA',
    [string]$CAHost = 'CA01.lab.local',
    [string]$Template = 'User',
    [string]$UserName = 'LAB\alice',
    [string]$Password = 'P@ssw0rd-alice',
    [string]$WorkDir = 'C:\lab\ces2b'
)

$ErrorActionPreference = 'Stop'
$exp = 'C:\lab\export'
New-Item -ItemType Directory -Force -Path $exp, $WorkDir, 'C:\lab\logs' | Out-Null
Write-Host "=== 2B-05-srv01-verify-ces on $env:COMPUTERNAME ==="
Write-Host "  kerberos URL: $KerberosUrl"
Write-Host "  userpass URL: $UserPassUrl"

& icacls $WorkDir /grant 'Users:(OI)(CI)M' 2>&1 | Out-Null

$runner = @'
param([string]$Dir, [string]$UrlKerb, [string]$UrlUserPass, [string]$CepKerb, [string]$CepUserPass, [string]$Template, [string]$UserName, [string]$Password)
$logPath = "$Dir\alice-ces.log"
function L { param([string]$m) Add-Content -Path $logPath -Value $m -Encoding UTF8 }

Set-Content -Path $logPath -Value ("whoami: " + (& whoami 2>&1)) -Encoding UTF8
L "start: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"

$issued = $false

function Try-Enroll {
    param([string]$Label, [string]$Url, [System.Management.Automation.PSCredential]$Credential)
    L "--- $Label : $Url ---"
    $j = Start-Job -ScriptBlock {
        param($Url, $Template, $Cred)
        $p = @{
            Template          = $Template
            Url               = $Url
            CertStoreLocation = 'Cert:\CurrentUser\My'
            ErrorAction       = 'Stop'
        }
        if ($Cred) { $p['Credential'] = $Cred }
        $r = Get-Certificate @p
        "status=$($r.Status) requestId=$($r.RequestId) subject=$($r.Certificate.Subject) thumb=$($r.Certificate.Thumbprint)"
    } -ArgumentList $Url, $Template, $Credential
    if (Wait-Job $j -Timeout 180) {
        $out = Receive-Job $j 2>&1 | ForEach-Object { "$_" }
        $out | ForEach-Object { L "$_" }
        if ($out -match 'status=Issued') { return $true }
        return $false
    }
    L "TIMEOUT after 180s"
    Stop-Job $j
    return $false
}

$cred = $null
if ($UserName -and $Password) {
    $cred = New-Object System.Management.Automation.PSCredential(
        $UserName, (ConvertTo-SecureString $Password -AsPlainText -Force))
}

# Get-Certificate -Url is a *policy* endpoint (CEP). The client loads the
# policy there, discovers the enrollment endpoint from the CA's
# msPKI-Enrollment-Servers attribute and enrolls at that CES. Pointing -Url at
# a CES endpoint fails at LoadPolicy with WS_E_ENDPOINT_FAULT_RECEIVED, which is
# what the first 2B attempt did.
# Both bindings are always tried, so the log proves each one independently
# instead of stopping at the first success.
if (Try-Enroll -Label 'attempt 1 CEP Kerberos -> CES Kerberos' -Url $CepKerb) { $issued = $true }
if (Try-Enroll -Label 'attempt 2 CEP UsernamePassword -> CES UsernamePassword' -Url $CepUserPass -Credential $cred) { $issued = $true }
if (-not $issued) {
    L '--- attempt 3 certreq against the Kerberos URL ---'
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
    Set-Content -Path "$Dir\alice-ces.inf" -Value $inf -Encoding ASCII
    $j = Start-Job -ScriptBlock {
        param($Dir, $Url)
        $o = @()
        $o += (& certreq -new -f "$Dir\alice-ces.inf" "$Dir\alice-ces.req" 2>&1 | ForEach-Object { "$_" })
        $o += "new_exit=$LASTEXITCODE"
        $o += (& certreq -submit -f -kerberos -config $Url "$Dir\alice-ces.req" "$Dir\alice-ces.cer" 2>&1 | ForEach-Object { "$_" })
        $o += "submit_exit=$LASTEXITCODE"
        $o -join [Environment]::NewLine
    } -ArgumentList $Dir, $UrlKerb
    if (Wait-Job $j -Timeout 180) {
        Receive-Job $j | ForEach-Object { L "$_" }
        if (Test-Path "$Dir\alice-ces.cer") { $issued = $true }
    } else {
        L 'attempt3 TIMEOUT after 180s'
        Stop-Job $j
    }
    Remove-Job $j -Force
}

# Dump every CA-issued certificate in alice's store.
$mine = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Issuer -like "*LAB-CA01-CA*" }
L "alice_store_ca_certs=$($mine.Count)"
foreach ($c in $mine) {
    L "cert subject=$($c.Subject) issuer=$($c.Issuer) thumb=$($c.Thumbprint) notAfter=$($c.NotAfter)"
}

if ($issued) {
    $latest = $mine | Sort-Object NotAfter -Descending | Select-Object -First 1
    if ($latest) {
        Export-Certificate -Cert $latest -FilePath "$Dir\alice-ces.cer" -Type CERT | Out-Null
        L '--- certutil -dump of the newest CA-issued certificate ---'
        (& certutil -dump "$Dir\alice-ces.cer" 2>&1) | ForEach-Object { L "$_" }
    }
}

L "issued=$issued"
L 'RESULT: ALICE_CES_DONE'
'@
Set-Content -Path "$WorkDir\alice-ces.ps1" -Value $runner -Encoding ASCII

$logPath = "$WorkDir\alice-ces.log"
Remove-Item $logPath -ErrorAction SilentlyContinue
$cred = New-Object System.Management.Automation.PSCredential(
    $UserName, (ConvertTo-SecureString $Password -AsPlainText -Force))
$proc = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
    -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput "$WorkDir\alice-out.txt" -RedirectStandardError "$WorkDir\alice-err.txt" `
    -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', "$WorkDir\alice-ces.ps1", '-Dir', $WorkDir, '-UrlKerb', $KerberosUrl,
        '-UrlUserPass', $UserPassUrl, '-CepKerb', $CepKerberosUrl, '-CepUserPass', $CepUserPassUrl, '-Template', $Template,
        '-UserName', $UserName, '-Password', $Password)
Write-Host "  alice process id=$($proc.Id)"

$deadline = (Get-Date).AddMinutes(12)
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 5
    if (Test-Path $logPath) {
        $t = Get-Content $logPath -Raw
        if ($t -match 'RESULT: ALICE_CES_DONE') { break }
    }
}
if (-not (Test-Path $logPath)) {
    Write-Host '--- alice stdout ---'
    Get-Content "$WorkDir\alice-out.txt" -ErrorAction SilentlyContinue | Write-Host
    Write-Host '--- alice stderr ---'
    Get-Content "$WorkDir\alice-err.txt" -ErrorAction SilentlyContinue | Write-Host
    throw "alice's CES enrollment produced no log."
}
$text = Get-Content "$logPath" -Raw
Set-Content -Path "$exp\2B-ces-alice-enroll.txt" -Value $text -Encoding UTF8
Write-Host $text

# CA side: the request rows alice created, so the CES submission is visible
# in the CA database and not only in the client store.
$rows = ((& certutil -config "$CAHost\$CAName" -view -restrict "Request.RequesterName=$UserName" -out 'RequestID,Request.RequesterName,CertificateTemplate,Request.Disposition,SerialNumber,Request.SubmittedWhen' 2>&1 | ForEach-Object { "$_" }) -join [Environment]::NewLine)
Set-Content -Path "$exp\2B-ces-ca-rows.txt" -Value $rows -Encoding UTF8

$issued = $text -match 'issued=True'
Write-Host "RESULT: CES_VERIFIED issued=$issued kerberos=$KerberosUrl userpass=$UserPassUrl"
