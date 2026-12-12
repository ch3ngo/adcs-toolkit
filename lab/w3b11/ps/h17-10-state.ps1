param([string]$Phase='baseline')
$ErrorActionPreference='Continue'
$o = "C:\lab\out\h17-$Phase.txt"
New-Item -ItemType Directory -Force 'C:\lab\out' | Out-Null
function W($s){ $s | Out-File $o -Append -Encoding utf8 }
Remove-Item $o -ErrorAction SilentlyContinue
W "=== H17 $Phase on $env:COMPUTERNAME $(Get-Date -Format o) ==="
W '--- Config_PreSignCert_Enabled ---'
(& certutil -getreg 'CA\Config_PreSignCert_Enabled' 2>&1) | ForEach-Object { W $_ }
W '--- Signing_Dummy_Private_Key ---'
(& certutil -getreg 'CA\Signing_Dummy_Private_Key' 2>&1) | ForEach-Object { W $_ }
W '--- values under the CA configuration root matching Presign|Dummy|Sign ---'
(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\LAB-CA01-CA').PSObject.Properties.Name |
  Where-Object { $_ -match 'Presign|PreSign|Dummy|Sign' } | ForEach-Object { W $_ }
if ($Phase -ne 'baseline') {
  W '--- restart CertSvc ---'
  Restart-Service certsvc -Force
  Start-Sleep -Seconds 5
  W "certsvc=$((Get-Service certsvc).Status)"
  W '--- values after restart ---'
  (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\LAB-CA01-CA').PSObject.Properties.Name |
    Where-Object { $_ -match 'Presign|PreSign|Dummy|Sign' } | ForEach-Object { W $_ }
  W '--- newest CA row ---'
  (& certutil -view -restrict "RequestID>=29" /out "RequestID,RequesterName,Disposition,RequestFlags,RequestAttributes,CertificateTemplate" 2>&1) |
    Select-Object -Last 40 | ForEach-Object { W $_ }
}
W 'RESULT: H17_STATE_OK'
Write-Host "wrote $o"
