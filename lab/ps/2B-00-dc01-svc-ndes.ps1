<#
2B-00-dc01-svc-ndes.ps1
Wave 2B: create the NDES service account LAB\svc-ndes and give it the shape a
real Intune certificate connector account has: an ordinary domain user, no
group membership beyond Domain Users, password never expires, no interactive
logon requirement.

Re-runnable: an existing account is left in place and its password reset.

Run on DC01 (the local Administrator there is the domain Administrator).
#>

param(
    [string]$Mac,
    [string]$UserName = 'svc-ndes',
    [string]$Password = 'P@ssw0rd-svc',
    [string]$Description = 'NDES service account for the lab.local certificate connector test'
)

$ErrorActionPreference = 'Stop'
$exp = 'C:\lab\export'
New-Item -ItemType Directory -Force -Path $exp, 'C:\lab\logs' | Out-Null
Write-Host "=== 2B-00-dc01-svc-ndes on $env:COMPUTERNAME ==="

$secure = ConvertTo-SecureString $Password -AsPlainText -Force
$existing = Get-ADUser -Filter "SamAccountName -eq '$UserName'" -Properties Description, MemberOf, PasswordNeverExpires, Enabled -ErrorAction SilentlyContinue

if (-not $existing) {
    New-ADUser -Name $UserName -SamAccountName $UserName -UserPrincipalName "$UserName@lab.local" `
        -Description $Description -AccountPassword $secure -Enabled $true `
        -PasswordNeverExpires $true -CannotChangePassword $false -Path 'CN=Users,DC=lab,DC=local' | Out-Null
    Write-Host "  created LAB\$UserName"
}
else {
    Set-ADAccountPassword -Identity $UserName -Reset -NewPassword $secure
    Set-ADUser -Identity $UserName -PasswordNeverExpires $true -Description $Description
    Write-Host "  account existed, password reset and flags re-applied"
}

$u = Get-ADUser -Identity $UserName -Properties Description, MemberOf, PasswordNeverExpires, Enabled, PasswordLastSet
$lines = @(
    "SamAccountName=$($u.SamAccountName)"
    "UserPrincipalName=$($u.UserPrincipalName)"
    "DistinguishedName=$($u.DistinguishedName)"
    "SID=$($u.SID.Value)"
    "Enabled=$($u.Enabled)"
    "PasswordNeverExpires=$($u.PasswordNeverExpires)"
    "PasswordLastSet=$($u.PasswordLastSet)"
    "Description=$($u.Description)"
    "MemberOf=$((($u.MemberOf) -join ','))"
    "groups: " + (((Get-ADPrincipalGroupMembership $UserName) | Select-Object -ExpandProperty Name) -join ',')
)
Set-Content -Path "$exp\2B-svc-ndes.txt" -Value ($lines -join [Environment]::NewLine) -Encoding UTF8
$lines | ForEach-Object { Write-Host "  $_" }

Write-Host "RESULT: SVC_NDES_READY sid=$($u.SID.Value)"
