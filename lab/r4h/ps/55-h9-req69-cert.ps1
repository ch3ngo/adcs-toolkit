# 55-h9-req69-cert.ps1 - Export Request 69 certificate from the CA DB for
# basicConstraints inspection. This is the IS_CROSS_CA cert from the original
# H9 block.
$ErrorActionPreference = 'Stop'
$outDir = 'C:\lab\export'
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }

$ca = 'LAB-CA01-CA'
"=== Exporting Request 69 from $ca ==="
$row = certutil -view -restrict "RequestID=69" -out "RawCertificate,CertificateTemplate,CommonName,RequesterName,RequestFlags" 2>&1
$row | Out-String

$certFile = "$outDir\req69.cer"
certutil -view -restrict "RequestID=69" -out RawCertificate 2>&1 | Out-Null
# Use GetCert to export
certutil -config "CA01\$ca" -getcert -f 69 $certFile 2>&1 | Out-String
if (Test-Path $certFile) {
    "=== Certificate saved to $certFile ==="
    certutil $certFile 2>&1 | Out-String
} else {
    "=== No cert file, trying CA view ==="
    certutil -ca.cert -config "CA01\$ca" 2>&1 | Select-String 'Error' | Out-String
}
"~DONE"
