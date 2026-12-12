param([string]$Mac,[string]$UserName='LAB\alice',[string]$Password='P@ssw0rd-alice')
$ErrorActionPreference='Continue'
$work='C:\lab\w3c\esc7'; New-Item -ItemType Directory -Force -Path $work | Out-Null
$log="$work\pending-approval.txt"
function T { param([string]$s) $s | Tee-Object -FilePath $log -Append }
"### ESC7 pending-request setup, $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') local" | Set-Content $log -Encoding UTF8
$cred = New-Object System.Management.Automation.PSCredential($UserName,(ConvertTo-SecureString $Password -AsPlainText -Force))
$file="$work\alice-approval.ps1"
@"
& C:\tools\Certify.exe manage-template --template ESC4-Writable --manager-approval
`$o = & C:\tools\Certify.exe enum-templates --template ESC4-Writable
(`$o | Select-String 'Manager Approval|Authorized Signatures').Line
"@ | Set-Content $file -Encoding ASCII
$out="$work\alice-approval.out.txt"
Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru -Wait -RedirectStandardOutput $out -RedirectStandardError "$work\alice-approval.err.txt" -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$file) | Out-Null
(Get-Content $out -Raw) -split "`r?`n" | Where-Object { $_.Trim() } | ForEach-Object { T "  $_" }
'RESULT: ESC7_PENDING_SETUP_DONE'
