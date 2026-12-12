<#
4bc-33-srv01-tls.ps1 - client-side TLS evidence against https://wsus.lab.local.
Run on SRV01 (or any domain member). Writes C:\lab\export\srv01-tls.txt.
#>
$out = 'C:\lab\export\srv01-tls.txt'
$o = @()
$o += "host=$env:COMPUTERNAME time=$(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
try {
    $r = Invoke-WebRequest 'https://wsus.lab.local' -UseBasicParsing -TimeoutSec 20
    $o += "HTTP=$($r.StatusCode) bytes=$($r.RawContentLength)"
} catch { $o += "HTTP_ERR=$($_.Exception.Message)" }
try {
    $tcp = New-Object Net.Sockets.TcpClient('wsus.lab.local', 443)
    $cb = [Net.Security.RemoteCertificateValidationCallback]{ param($sender, $certificate, $chain, $errors) return $true }
    $ssl = New-Object Net.Security.SslStream($tcp.GetStream(), $false, $cb)
    $ssl.AuthenticateAsClient('wsus.lab.local')
    $o += "TLS_PROTOCOL=$($ssl.SslProtocol)"
    $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]$ssl.RemoteCertificate
    $o += "SUBJECT=$($cert.Subject)"
    $o += "ISSUER=$($cert.Issuer)"
    $o += "THUMB=$($cert.GetCertHashString())"
    $san = $cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
    if ($san) { $o += "SAN=$($san.Format($false))" }
    $ssl.Close(); $tcp.Close()
} catch { $o += "TLS_ERR=$($_.Exception.Message)" }
$o | Set-Content $out -Encoding UTF8
