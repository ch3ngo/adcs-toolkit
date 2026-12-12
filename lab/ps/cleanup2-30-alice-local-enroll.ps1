<#
cleanup2-30-alice-local-enroll.ps1
Fallback PKINIT proof for patched-latest: enroll as LAB\alice through the local
CA RPC (no SMB named-pipe leg from Kali, which is the part that stalls in the
CA warm-up window), then export the certificate and key as a PFX.

Writes C:\lab\export\alice-local.pfx (password 'x') and a transcript.
Run on CA01 as local Administrator.
#>
$ErrorActionPreference = 'Continue'
$outDir = 'C:\lab\export'; New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$out = "$outDir\cleanup2-alice-local-enroll.txt"
"local enrollment $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') host=$env:COMPUTERNAME" | Set-Content -Path $out -Encoding UTF8
function Say($s) { $s | Tee-Object -FilePath $out -Append | Out-Host }

$work = 'C:\lab\state'; New-Item -ItemType Directory -Force -Path $work | Out-Null
$body = @'
$ErrorActionPreference = "Stop"
"whoami=" + (whoami)
$existing = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -like '*CN=alice*' }
"existing_alice_certs=" + $existing.Count
$r = Get-Certificate -Template User -CertStoreLocation Cert:\CurrentUser\My -ErrorAction Stop
"request_status=" + $r.Status
$c = $r.Certificate
"thumbprint=" + $c.Thumbprint
"subject=" + $c.Subject
$pw = ConvertTo-SecureString -String "x" -AsPlainText -Force
Export-PfxCertificate -Cert $c -FilePath "C:\lab\export\alice-local.pfx" -Password $pw | Out-Null
"pfx_bytes=" + (Get-Item "C:\lab\export\alice-local.pfx").Length
'SID_EXT_MARKER_TEST'
'@
$aliceScript = "$work\cleanup2-alice-local-enroll.ps1"
$body | Set-Content -Path $aliceScript -Encoding ASCII
$cred = New-Object System.Management.Automation.PSCredential('LAB\alice', (ConvertTo-SecureString 'P@ssw0rd-alice' -AsPlainText -Force))
$aliceOut = "$work\cleanup2-alice-local-enroll.out.txt"
Remove-Item $aliceOut -ErrorAction SilentlyContinue
Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
    -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru -Wait `
    -RedirectStandardOutput $aliceOut -RedirectStandardError "$work\cleanup2-alice-local-enroll.err.txt" `
    -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$aliceScript) | Out-Null
if (Test-Path $aliceOut) { (Get-Content $aliceOut -Raw) -split "`r?`n" | Where-Object { $_.Trim() } | ForEach-Object { Say "  $_" } }
if (Test-Path "$work\cleanup2-alice-local-enroll.err.txt") { Get-Content "$work\cleanup2-alice-local-enroll.err.txt" | Where-Object { $_.Trim() } | ForEach-Object { Say "  ERR $_" } }
Say ("pfx_present=" + (Test-Path 'C:\lab\export\alice-local.pfx'))
Say 'RESULT: CLEANUP2_LOCAL_ENROLL_DONE'
