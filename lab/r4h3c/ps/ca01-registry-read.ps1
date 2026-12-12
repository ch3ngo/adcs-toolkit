# r4h3c/ps/ca01-registry-read.ps1 - row 50: replace the CA registry Security
# blob with the version that carries alice Read (0x100), read it back, then
# restart CertSvc so the CA enforces the registry copy. 11/12/2026.
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force 'C:\lab\export' | Out-Null
$out = 'C:\lab\export\r4h3c-registry-read.txt'
$key = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\LAB-CA01-CA'
$before = (Get-ItemProperty -Path $key -Name Security).Security
[Convert]::ToBase64String($before) | Out-File -FilePath 'C:\lab\export\r4h3c-registry-before.b64' -Encoding ascii
$b64 = (Get-Content 'C:\lab\sec-new.b64' -Raw).Trim()
$new = [Convert]::FromBase64String($b64)
Set-ItemProperty -Path $key -Name Security -Value $new -Type Binary
$after = (Get-ItemProperty -Path $key -Name Security).Security
[Convert]::ToBase64String($after) | Out-File -FilePath 'C:\lab\export\r4h3c-registry-after.b64' -Encoding ascii
$L = @()
$L += "key=$key"
$L += "before_bytes=" + $before.Length + " after_bytes=" + $after.Length
$L += "before_sha256=" + ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($before)) -replace '-','')
$L += "after_sha256="  + ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($after)) -replace '-','')
$L += "restarting CertSvc"
Restart-Service CertSvc -Force
Start-Sleep -Seconds 5
$L += "CertSvc_status=" + (Get-Service CertSvc).Status
$L += "certutil_ping=" + ((certutil -ping 2>&1) -join ' ')
$L | Out-File -FilePath $out -Encoding utf8
$L
