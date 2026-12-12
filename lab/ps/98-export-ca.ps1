<#
98-export-ca.ps1
Exports the CA configuration as text: registry (certutil -getreg CA), the template
list (certutil -CATemplates), the CA certificate, and the CA role state.
Written to C:\lab\export\ so build.sh can pull it back with guestcontrol copyfrom.
#>

$ErrorActionPreference = 'Stop'
$Out = 'C:\lab\export'
New-Item -ItemType Directory -Force -Path $Out | Out-Null

Write-Host "=== 98-export-ca on $env:COMPUTERNAME ==="

# Redirect with Out-String + Out-File: cmd-style redirect writes UTF-16LE, which
# greps and editors then fail to read. UTF-8 keeps the evidence quotable.
& certutil -getreg CA 2>&1 | Out-String | Out-File -FilePath "$Out\certutil-getreg-CA.txt" -Encoding utf8
& certutil -CATemplates 2>&1 | Out-String | Out-File -FilePath "$Out\certutil-CATemplates.txt" -Encoding utf8
& certutil -CAInfo 2>&1 | Out-String | Out-File -FilePath "$Out\certutil-CAInfo.txt" -Encoding utf8
& certutil -ping 2>&1 | Out-String | Out-File -FilePath "$Out\certutil-ping.txt" -Encoding utf8

# CA certificate as PEM for the record
& certutil -ca.cert "$Out\LAB-CA01-CA.cer" | Out-Null
& certutil -encode "$Out\LAB-CA01-CA.cer" "$Out\LAB-CA01-CA.pem" | Out-Null

$summary = @()
$summary += "=== CA role state ($(Get-Date -Format 'dd/MM/yyyy HH:mm')) ==="
$summary += (Get-Service CertSvc, W3SVC | Select-Object Name, Status, StartType) | Format-Table -AutoSize | Out-String
$summary += "=== Installed ADCS features ==="
$summary += (Get-WindowsFeature -Name ADCS-* | Select-Object Name, Installed) | Format-Table -AutoSize | Out-String
$summary += "=== certsrv virtual dirs ==="
$summary += (Get-WebVirtualDirectory -Site 'Default Web Site' -ErrorAction SilentlyContinue |
             Select-Object Name, Path) | Format-Table -AutoSize | Out-String
$summary += "=== HTTP bindings on Default Web Site ==="
$summary += (Get-WebBinding -Name 'Default Web Site' -ErrorAction SilentlyContinue |
             Select-Object protocol, bindingInformation) | Format-Table -AutoSize | Out-String
$summary += "=== certutil -getreg CA (tail) ==="
$summary += (Get-Content "$Out\certutil-getreg-CA.txt" | Select-Object -First 60) -join "`r`n"

($summary -join "`r`n") | Out-File -FilePath "$Out\ca-summary.txt" -Encoding utf8
Write-Host ($summary -join "`n")
Write-Host "RESULT: EXPORT_CA_OK"
