<#
W3B-15-srv01-carol-publish.ps1
Wave 3 block 2: ESC5 sub-case B, the publish action, as LAB\carol.

carol holds WriteProperty on certificateTemplates on the CA's enrollment
service object. This script reads the list, adds SubCA (unpublished on purpose
in wave 2A, the ESC7 precondition), and reads back.

Runs on SRV01 as the local Administrator; the directory work runs as carol.
#>

param([string]$Mac, [string]$UserName = 'LAB\carol', [string]$Password = 'P@ssw0rd-carol', [string]$Template = 'SubCA')

$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path 'C:\lab\export\esc5' | Out-Null
$log = 'C:\lab\export\esc5\carol-publish.txt'
$cred = New-Object System.Management.Automation.PSCredential(
    $UserName, (ConvertTo-SecureString $Password -AsPlainText -Force))

$body = @"
`$ErrorActionPreference = 'Continue'
Import-Module ActiveDirectory
`$cfg = (Get-ADRootDSE).configurationNamingContext
`$es = "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,`$cfg"
"identity: `$([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"
`$o = Get-ADObject -Identity `$es -Properties certificateTemplates
"published before (`$(@(`$o.certificateTemplates).Count)): " + ((`$o.certificateTemplates | Sort-Object) -join ', ')
"contains $Template : `$(`$o.certificateTemplates -contains '$Template')"
if (-not (`$o.certificateTemplates -contains '$Template')) {
    try {
        Set-ADObject -Identity `$es -Add @{ certificateTemplates = '$Template' } -ErrorAction Stop
        'PUBLISH: SUCCESS'
    } catch { "PUBLISH FAILED: `$(`$_.Exception.Message)" }
} else { 'already published, nothing to do' }
`$o2 = Get-ADObject -Identity `$es -Properties certificateTemplates
"published after (`$(@(`$o2.certificateTemplates).Count)): " + ((`$o2.certificateTemplates | Sort-Object) -join ', ')
"contains $Template : `$(`$o2.certificateTemplates -contains '$Template')"
"@

Set-Content -Path 'C:\lab\w3b-carol-publish.ps1' -Value $body -Encoding ASCII
Remove-Item $log -ErrorAction SilentlyContinue
$p = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
    -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru -Wait `
    -RedirectStandardOutput $log -RedirectStandardError 'C:\lab\export\esc5\carol-publish.err.txt' `
    -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','C:\lab\w3b-carol-publish.ps1')
Get-Content $log | ForEach-Object { Write-Host $_ }
Write-Host "carol child exit=$($p.ExitCode)"
Write-Host 'RESULT: CAROL_PUBLISH_DONE'
