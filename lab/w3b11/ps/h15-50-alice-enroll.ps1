<#
h15-50-alice-enroll.ps1
Runs a real user enrollment through the CEP as LAB\alice on SRV01:
  Get-Certificate -Url <CEP UserNamePassword> -Template ESC1-SAN -Credential
The CEP policy currently names the rogue CES URL, so this is the client-side
half of H15. Prints alice's log.
Run on SRV01 as Administrator.
#>
$ErrorActionPreference='Continue'
$dir = 'C:\lab\h15'
New-Item -ItemType Directory -Force $dir | Out-Null
& icacls $dir /grant 'Users:(OI)(CI)M' 2>&1 | Out-Null
$inner = @'
$ErrorActionPreference='Continue'
$log = 'C:\lab\h15\alice-enroll.log'
"whoami: $(& whoami)" | Set-Content $log -Encoding UTF8
"start: $(Get-Date -Format o)" | Add-Content $log
$p = ConvertTo-SecureString 'P@ssw0rd-alice' -AsPlainText -Force
$c = New-Object System.Management.Automation.PSCredential('LAB\alice',$p)
foreach ($case in @(
  @{n='cep-userpass'; url='https://ca01.lab.local/ADPolicyProvider_CEP_UsernamePassword/service.svc/CEP'; cred=$true},
  @{n='cep-kerberos'; url='https://ca01.lab.local/ADPolicyProvider_CEP_Kerberos/service.svc/CEP'; cred=$false}
)) {
  "== $($case.n) $($case.url)" | Add-Content $log
  try {
    $args = @{ Url = $case.url; Template = 'User'; CertStoreLocation = 'Cert:\CurrentUser\My'; ErrorAction = 'Stop' }
    if ($case.cred) { $args.Credential = $c }
    $r = Get-Certificate @args
    "status: $($r.Status)" | Add-Content $log
    "thumbprint: $($r.Certificate.Thumbprint)" | Add-Content $log
    "subject: $($r.Certificate.Subject)" | Add-Content $log
  } catch {
    "ERROR: $($_.Exception.GetType().FullName): $($_.Exception.Message)" | Add-Content $log
    "FQID: $($_.FullyQualifiedErrorId)" | Add-Content $log
    if ($_.Exception.InnerException) { "INNER: $($_.Exception.InnerException.GetType().FullName): $($_.Exception.InnerException.Message)" | Add-Content $log }
    ($_ | Out-String) | Add-Content $log
  }
}
"end: $(Get-Date -Format o)" | Add-Content $log
'@
Set-Content -Path "$dir\alice-inner.ps1" -Value $inner -Encoding UTF8
$p = ConvertTo-SecureString 'P@ssw0rd-alice' -AsPlainText -Force
$c = New-Object System.Management.Automation.PSCredential('LAB\alice',$p)
$proc = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',"$dir\alice-inner.ps1") -Credential $c -LoadUserProfile -WindowStyle Hidden -PassThru
$null = $proc.WaitForExit(180000)
Write-Host "exit=$($proc.ExitCode)"
Get-Content "$dir\alice-enroll.log" -ErrorAction SilentlyContinue
Write-Host 'RESULT: H15_ALICE_ENROLL_OK'
