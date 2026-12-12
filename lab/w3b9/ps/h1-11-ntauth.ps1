# h1-11-ntauth.ps1 - operate the DC01 local enterprise NTAuth store and dump it.
#   -Action dump
#   -Action add -Path C:\lab\h1ca.cer
#   -Action del -Thumb <sha1>
#   -Action restartkdc
param(
    [string]$Action = 'dump',
    [string]$Path = '',
    [string]$Thumb = ''
)
$ErrorActionPreference = 'Continue'
function Dump {
    "--- certutil -store -enterprise NTAuth (Subject/NotAfter/Thumbprint) ---"
    & certutil -store -enterprise NTAuth 2>&1 | Select-String -Pattern 'Subject:|NotAfter:|Cert Hash\(sha1\):' | ForEach-Object { $_.Line.Trim() }
    "--- registry HKLM\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuth\Certificates ---"
    $k = 'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuth\Certificates'
    if (Test-Path $k) { (Get-ChildItem $k | ForEach-Object { $_.PSChildName }) -join "`n" } else { '<no key>' }
}
switch ($Action) {
  'dump' { Dump }
  'add' {
    & certutil -addstore -f -enterprise NTAuth $Path 2>&1 | Select-Object -Last 2
    Dump
  }
  'del' {
    & certutil -delstore -enterprise NTAuth $Thumb 2>&1 | Select-Object -Last 2
    Dump
  }
  'restartkdc' {
    Restart-Service kdc -Force
    Start-Sleep -Seconds 4
    "kdc=$((Get-Service kdc).Status)"
  }
  'enablecapi' {
    & wevtutil sl Microsoft-Windows-CAPI2/Operational /e:true 2>&1
    "capi2_enabled=$((Get-WinEvent -ListLog Microsoft-Windows-CAPI2/Operational).IsEnabled)"
  }
  default { "unknown action $Action" }
}
'~DONE'
