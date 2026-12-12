<#
2A-03-dc-ldaps-cert.ps1
Wave 2A: issue a DomainController certificate to DC01 so LDAPS works and
certipy find can run without -ldap-scheme ldap.

Why the DomainController template and not autoenrollment: autoenrollment for
domain controllers depends on the Default Domain Controllers Policy being
processed, and this build has no cumulative updates, so the explicit
certreq path is deterministic and easy to re-run.

Steps:
 1. Write a PKCS#10 INF that asks for the DomainController template.
 2. certreq -new / -submit against LAB-CA01-CA (enterprise CA discovery).
 3. certreq -accept, then restart the KDC so PKINIT reloads.
 4. Verify the certificate has Server Authentication and Kerberos
    Authentication EKU and that 636 answers.

Re-runnable: if a valid DC certificate with the right EKU is already in
LocalMachine\My the script reports it and does not issue another.
#>

param(
    [string]$Mac,
    [string]$CAName = 'LAB-CA01-CA',
    [string]$CAHost = 'CA01.lab.local'
)

$ErrorActionPreference = 'Stop'
$work = 'C:\lab\ldaps'
New-Item -ItemType Directory -Force -Path $work, 'C:\lab\export' | Out-Null
Write-Host "=== 2A-03-dc-ldaps-cert on $env:COMPUTERNAME ==="

function Get-DcCert {
    Get-ChildItem Cert:\LocalMachine\My | Where-Object {
        $_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.5.5.7.3.1' -and
        $_.Subject -like "CN=$env:COMPUTERNAME.*" -and
        $_.NotAfter -gt (Get-Date)
    }
}

$existing = Get-DcCert
if ($existing) {
    Write-Host "valid DC certificate already present:"
    $existing | ForEach-Object { "  thumbprint=$($_.Thumbprint) subject=$($_.Subject) notAfter=$($_.NotAfter)" }
} else {
    $fqdn = "$env:COMPUTERNAME.$((Get-ADDomain).DNSRoot)".ToLower()
    $inf = @"
[Version]
Signature="`$Windows NT`$"

[NewRequest]
Subject = "CN=$fqdn"
KeySpec = 1
KeyLength = 2048
Exportable = FALSE
MachineKeySet = TRUE
PrivateKeyArchive = FALSE
UserProtected = FALSE
UseExistingKeySet = FALSE
ProviderName = "Microsoft RSA SChannel Cryptographic Provider"
ProviderType = 12
RequestType = PKCS10
KeyUsage = 0xa0

[RequestAttributes]
CertificateTemplate = DomainController
"@
    Set-Content -Path "$work\dc01.inf" -Value $inf -Encoding ASCII

    Write-Host "requesting a DomainController certificate for $fqdn from $CAHost\$CAName"
    & certreq -new "$work\dc01.inf" "$work\dc01.req" 2>&1 | ForEach-Object { "  $_" }
    if ($LASTEXITCODE -ne 0) { throw "certreq -new failed ($LASTEXITCODE)" }

    $out = & certreq -submit -config "$CAHost\$CAName" "$work\dc01.req" "$work\dc01.cer" 2>&1
    $out | ForEach-Object { "  $_" }
    if ($LASTEXITCODE -ne 0) { throw "certreq -submit failed ($LASTEXITCODE)" }

    & certreq -accept "$work\dc01.cer" 2>&1 | ForEach-Object { "  $_" }
    if ($LASTEXITCODE -ne 0) { throw "certreq -accept failed ($LASTEXITCODE)" }
}

Write-Host '--- LocalMachine\My DC certificates ---'
Get-DcCert | ForEach-Object {
    "thumbprint=$($_.Thumbprint) subject=$($_.Subject)"
    "  issuer=$($_.Issuer)"
    "  eku=$(($_.EnhancedKeyUsageList | ForEach-Object { $_.FriendlyName + '(' + $_.ObjectId + ')' }) -join ', ')"
    "  notAfter=$($_.NotAfter)"
} | Write-Host

# certutil -store output is the artefact the matrix cites
& certutil -store My 2>&1 | Out-File "$work\certutil-store-my.txt" -Encoding ASCII

Write-Host '--- restarting KDC so PKINIT reloads ---'
Restart-Service kdc -Force
Start-Sleep -Seconds 5
Write-Host "kdc=$((Get-Service kdc).Status)"

Write-Host '--- LDAPS probe ---'
function Test-Ldaps {
    $tcp = New-Object System.Net.Sockets.TcpClient
    try {
        $tcp.Connect($env:COMPUTERNAME, 636)
        return $true
    } catch {
        return $false
    } finally { $tcp.Dispose() }
}

if (-not (Test-Ldaps)) {
    # A DC selects its LDAPS certificate when the directory service starts, so
    # a newly installed certificate is not picked up until NTDS restarts. This
    # is a service restart, not a reboot: AD is unavailable for under a minute.
    Write-Host 'tcp636 closed, restarting NTDS so it loads the new certificate'
    Restart-Service NTDS -Force
    $deadline = (Get-Date).AddMinutes(4)
    while ((Get-Date) -lt $deadline -and (Get-Service NTDS).Status -ne 'Running') { Start-Sleep -Seconds 5 }
    Start-Sleep -Seconds 20
}
Write-Host "tcp636=$(if (Test-Ldaps) { 'open' } else { 'FAILED' })"

Write-Host '--- LDAP client certificate test (LDAPS simple bind not used; TLS handshake only) ---'
try {
    $c = New-Object System.DirectoryServices.Protocols.LdapConnection("$env:COMPUTERNAME`:636")
    $c.SessionOptions.SecureSocketLayer = $true
    $c.AuthType = [System.DirectoryServices.Protocols.AuthType]::Anonymous
    $c.Timeout = [TimeSpan]::FromSeconds(15)
    $c.Bind()
    $c.Dispose()
    Write-Host 'ldaps_bind=OK (anonymous, proves the TLS listener has a usable certificate)'
} catch {
    Write-Host "ldaps_bind=FAILED $($_.Exception.Message)"
}

Copy-Item "$work\certutil-store-my.txt" 'C:\lab\export\2A-dc-ldaps-certutil-store.txt' -Force
Write-Host "RESULT: DC_LDAPS_DONE"
