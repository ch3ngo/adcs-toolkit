<#
03-dc01-users.ps1
Creates the three low-privilege lab users and prints a health summary of the new DC.
Runs after the promotion reboot.

Design notes:
 - alice, bob, carol: plain Domain Users, distinct passwords since 03/12/2026
   (item 45: the old shared password gave all three the same NT hash),
   PasswordNeverExpires so the lab never expires mid-engagement.
 - The default ms-DS-MachineAccountQuota (10) is left untouched, later waves need it.
#>

$ErrorActionPreference = 'Stop'
$LogDir = 'C:\lab\logs'
New-Item -ItemType Directory -Force -Path $LogDir, 'C:\lab\export' | Out-Null
Start-Transcript -Path "$LogDir\03-dc01-users.log" -Append | Out-Null

$UserPass = @{ alice = 'P@ssw0rd-alice'; bob = 'P@ssw0rd-bob'; carol = 'P@ssw0rd-carol' }
$Users    = @('alice', 'bob', 'carol')

Import-Module ActiveDirectory -ErrorAction Stop

foreach ($u in $Users) {
    $existing = Get-ADUser -Filter "sAMAccountName -eq '$u'" -ErrorAction SilentlyContinue
    if ($existing) {
        Write-Host "user $u already exists"
        continue
    }
    New-ADUser -Name $u `
        -SamAccountName $u `
        -UserPrincipalName "$u@lab.local" `
        -DisplayName $u `
        -AccountPassword (ConvertTo-SecureString $UserPass[$u] -AsPlainText -Force) `
        -Enabled $true `
        -PasswordNeverExpires $true `
        -ChangePasswordAtLogon $false `
        -Path 'CN=Users,DC=lab,DC=local'
    Write-Host "created user $u"
}

Write-Host "--- users ---"
Get-ADUser -Filter * -Properties PasswordNeverExpires |
    Select-Object SamAccountName, Enabled, DistinguishedName |
    Format-Table -AutoSize | Out-String | Write-Host

Write-Host "--- domain ---"
Get-ADDomain | Select-Object DNSRoot, NetBIOSName, DomainMode, PDCEmulator, DistinguishedName |
    Format-List | Out-String | Write-Host
Get-ADForest | Select-Object RootDomain, ForestMode, GlobalCatalogs, SchemaMaster |
    Format-List | Out-String | Write-Host

Write-Host "--- machine account quota ---"
$q = (Get-ADObject -Identity ((Get-ADDomain).DistinguishedName) -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'
Write-Host "ms-DS-MachineAccountQuota = $q"

Write-Host "--- dcdiag summary ---"
dcdiag /test:advertising /test:sysvolcheck 2>&1 | Select-String -Pattern 'passed|failed|error' | Out-String | Write-Host

Write-Host "RESULT: DC_USERS_OK"
Stop-Transcript | Out-Null
