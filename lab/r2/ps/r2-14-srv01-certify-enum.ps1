<#
r2-14-srv01-certify-enum.ps1
Item 4: Certify 2.0 (enum-templates verb in this build) as LAB\alice.
  --current-user   templates alice can enrol in
  --vulnerable     Certify's vulnerable filter
Question: does --current-user list ESC1-SAN even though the Enroll ACE names
the user directly (which the --vulnerable filter misses)?
#>
$ErrorActionPreference = 'Continue'
$work = 'C:\lab\export\r2'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$runner = @'
$ErrorActionPreference = 'Continue'
& C:\tools\Certify.exe enum-templates --current-user *> C:\lab\export\r2\04-certify-currentuser.txt
'exit-current-user=' + $LASTEXITCODE | Add-Content C:\lab\export\r2\04-certify-exits.txt
& C:\tools\Certify.exe enum-templates --vulnerable *> C:\lab\export\r2\04-certify-vulnerable.txt
'exit-vulnerable=' + $LASTEXITCODE | Add-Content C:\lab\export\r2\04-certify-exits.txt
& C:\tools\Certify.exe enum-templates *> C:\lab\export\r2\04-certify-all.txt
'exit-all=' + $LASTEXITCODE | Add-Content C:\lab\export\r2\04-certify-exits.txt
'@
Set-Content -Path 'C:\lab\r2-14-run.ps1' -Value $runner -Encoding ASCII
$cred = New-Object System.Management.Automation.PSCredential('LAB\alice', (ConvertTo-SecureString 'P@ssw0rd-alice' -AsPlainText -Force))
$p = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru -Wait -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','C:\lab\r2-14-run.ps1')
Write-Host "alice child exit=$($p.ExitCode)"
foreach ($f in @('04-certify-currentuser.txt','04-certify-vulnerable.txt','04-certify-all.txt','04-certify-exits.txt')) {
    if (Test-Path "$work\$f") { Write-Host ("{0}: {1} bytes" -f $f, (Get-Item "$work\$f").Length) } else { Write-Host "$f MISSING" }
}
Write-Host "`n===== current-user: ESC1-SAN / ESC3-Agent / template lines ====="
if (Test-Path "$work\04-certify-currentuser.txt") { Select-String -Path "$work\04-certify-currentuser.txt" -Pattern 'ESC1-SAN|ESC3-Agent|Vulnerable|Template Name|Enrol' | Select-Object -First 30 | ForEach-Object { Write-Host $_.Line } }
Write-Host "`n===== vulnerable: ESC1-SAN ====="
if (Test-Path "$work\04-certify-vulnerable.txt") { Select-String -Path "$work\04-certify-vulnerable.txt" -Pattern 'ESC1-SAN|ESC3-Agent|Template Name' | Select-Object -First 20 | ForEach-Object { Write-Host $_.Line } }
Write-Host 'RESULT: R2_CERTIFY_ENUM_DONE'
