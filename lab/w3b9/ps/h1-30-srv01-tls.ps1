# h1-30-srv01-tls.ps1 - does SRV01 trust a TLS server certificate issued by the
# H1 CA (which chains to the enterprise root) with no warning?
#   -HostName wsus.lab.local -Port 8443 -Ip 10.0.0.50
param(
    [string]$HostName = 'wsus.lab.local',
    [int]$Port = 8443,
    [string]$Ip = '10.0.0.50'
)
$ErrorActionPreference = 'Continue'
$hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
if (-not (Select-String -Path $hosts -Pattern "\s$([regex]::Escape($HostName))(\s|$)" -Quiet)) {
    Add-Content -Path $hosts -Value "$Ip`t$HostName"
    "hosts: added $Ip $HostName"
} else { "hosts: $HostName already present" }

"=== Invoke-WebRequest https://${HostName}:${Port}/ ==="
try {
    $r = Invoke-WebRequest -Uri "https://${HostName}:${Port}/" -UseBasicParsing -TimeoutSec 20
    "IWR_OK status=$($r.StatusCode) bytes=$($r.RawContentLength)"
} catch {
    "IWR_FAIL $($_.Exception.Message)"
}

"=== .NET SslStream (policy errors reported, handshake forced) ==="
$script:policyErrors = 'none'
try {
    $tcp = New-Object Net.Sockets.TcpClient($HostName, $Port)
    $cb = [Net.Security.RemoteCertificateValidationCallback]{ param($s,$c,$ch,$e) $script:policyErrors = $e; return $true }
    $ssl = New-Object Net.Security.SslStream($tcp.GetStream(), $false, $cb)
    $ssl.AuthenticateAsClient($HostName)
    "ssl_protocol=$($ssl.SslProtocol) policyErrors=$script:policyErrors"
    $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
    "subject=$($cert.Subject)"
    "issuer=$($cert.Issuer)"
    $ch = New-Object Security.Cryptography.X509Certificates.X509Chain
    $ch.ChainPolicy.RevocationMode = 'NoCheck'
    $ok = $ch.Build($cert)
    "chain_ok=$ok"
    foreach ($e in $ch.ChainElements) { "  element=$($e.Certificate.Subject)" }
    "  chain_status=$($ch.ChainStatus | ForEach-Object { $_.Status })"
    $ssl.Dispose(); $tcp.Close()
} catch { "SSL_FAIL $($_.Exception.Message)" }
'~DONE'
