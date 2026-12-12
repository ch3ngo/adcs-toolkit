<#
W3B-02c-srv01-enum-fix2.ps1
Wave 3 block 2: third pass on the two enumeration tools that still failed.

- PSPKIAudit: Get-AuditPKIADObjectControllers splats @PSBoundParameters and
  also passes -ErrorAction, so ANY explicitly bound common parameter is
  duplicated and the call throws. Call it with no bound common parameters.
  Invoke-PKIAudit in this build takes no -OutputPath.
- Locksmith: -Mode 1 calls Update-ESC1Remediation, which prompts; under
  -NonInteractive it throws. Feed stdin from a file of 'n' answers through
  cmd.exe redirection instead.
#>

param(
    [string]$Mac,
    [string]$UserName = 'LAB\alice',
    [string]$Password = 'P@ssw0rd-alice'
)

$ErrorActionPreference = 'Continue'
$dir = 'C:\lab\export\windows-enum'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$cred = New-Object System.Management.Automation.PSCredential(
    $UserName, (ConvertTo-SecureString $Password -AsPlainText -Force))

function Invoke-AsAlice {
    param([string]$Name, [string]$Body, [switch]$FeedStdin)
    $script = "$dir\_run-$Name.ps1"
    $o = "$dir\$Name.txt"
    $e = "$dir\$Name.err.txt"
    Set-Content -Path $script -Value $Body -Encoding ASCII
    Remove-Item $o, $e -ErrorAction SilentlyContinue
    if ($FeedStdin) {
        $answers = "$dir\_answers-$Name.txt"
        (1..400 | ForEach-Object { 'n' }) | Set-Content -Path $answers -Encoding ASCII
        $inner = "/c `"`"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`" -NoProfile -ExecutionPolicy Bypass -File `"$script`" < `"$answers`" > `"$o`" 2> `"$e`"`""
        $p = Start-Process -FilePath 'C:\Windows\System32\cmd.exe' -Credential $cred `
            -WindowStyle Hidden -PassThru -Wait -ArgumentList $inner
    } else {
        $p = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
            -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru -Wait `
            -RedirectStandardOutput $o -RedirectStandardError $e `
            -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$script)
    }
    Write-Host ("[{0}] alice exit={1} out={2} bytes err={3} bytes" -f $Name, $p.ExitCode,
        (Get-Item $o -ErrorAction SilentlyContinue).Length, (Get-Item $e -ErrorAction SilentlyContinue).Length)
}

Invoke-AsAlice -Name 'pspkiaudit-objectcontrollers' -Body @'
$ErrorActionPreference = 'Continue'
. C:\tools\PSPKIAudit\PSPKIAudit-main\Code\Invoke-PKIAudit.ps1
"whoami: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"
'--- Get-AuditPKIADObjectControllers | Format-PKIAdObjectControllers ---'
try {
    $c = Get-AuditPKIADObjectControllers
    Format-PKIAdObjectControllers $c | Out-String -Width 250
} catch {
    "FAILED: $($_.Exception.Message)"
    $_.ScriptStackTrace
}
'@

Invoke-AsAlice -Name 'pspkiaudit-invoke' -Body @'
$ErrorActionPreference = 'Continue'
. C:\tools\PSPKIAudit\PSPKIAudit-main\Code\Invoke-PKIAudit.ps1
'--- Invoke-PKIAudit (console) ---'
try {
    Invoke-PKIAudit | Out-String -Width 220
} catch {
    "INVOKE FAILED: $($_.Exception.Message)"
    $_.ScriptStackTrace
}
'@

Invoke-AsAlice -Name 'locksmith-mode1' -FeedStdin -Body @'
$ErrorActionPreference = 'Continue'
Import-Module C:\tools\Locksmith\Locksmith-main\Locksmith.psd1 -Force
"whoami: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"
"module version: $((Get-Module Locksmith).Version)"
'--- Invoke-Locksmith -Mode 1 (stdin fed with n) ---'
try {
    Invoke-Locksmith -Mode 1 | Out-String -Width 220
} catch {
    "MODE1 FAILED: $($_.Exception.Message)"
    $_.ScriptStackTrace
}
'@

Invoke-AsAlice -Name 'locksmith-json' -Body @'
$ErrorActionPreference = 'Continue'
Import-Module C:\tools\Locksmith\Locksmith-main\Locksmith.psd1 -Force
$out = 'C:\lab\export\windows-enum\locksmith'
New-Item -ItemType Directory -Force -Path $out | Out-Null
try {
    Invoke-Locksmith -Mode 0 -OutputPath $out -Format JSON | Out-Null
    'json mode 0 written'
} catch { "JSON FAILED: $($_.Exception.Message)" }
Get-ChildItem $out | ForEach-Object { "file: $($_.Name) ($($_.Length) bytes)" }
'@

Write-Host 'RESULT: WINDOWS_ENUM_FIX2_DONE'
