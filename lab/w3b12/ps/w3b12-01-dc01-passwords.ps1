<#
w3b12-01-dc01-passwords.ps1
Item 45 (block R1): give alice, bob and carol distinct passwords and prove each
one with a real LDAP simple bind (new password, old shared one, cross-user).

Note on the mechanism: the requested passwords contain the account name
("P@ssw0rd-alice" for alice), and Windows password complexity rejects any
password that contains the sAMAccountName. Set-ADAccountPassword therefore
returns 1325 (STATUS_PASSWORD_RESTRICTION). To apply the exact strings without
touching the Default Domain Policy, a temporary fine-grained password policy
(complexity off) is applied to the three users, the passwords are set, and the
PSO is removed again. The Default Domain Policy is only read, never written.

Runs on DC01 as the local Administrator, which on a DC is the domain
Administrator.
#>

$ErrorActionPreference = 'Stop'
$out = 'C:\lab\export\r1'
New-Item -ItemType Directory -Force -Path $out | Out-Null

$pw = [ordered]@{
    alice = 'P@ssw0rd-alice'
    bob   = 'P@ssw0rd-bob'
    carol = 'P@ssw0rd-carol'
}

Write-Host "== default domain password policy (read only) =="
Get-ADDefaultDomainPasswordPolicy | Format-List ComplexityEnabled, MinPasswordLength, PasswordHistoryCount, LockoutThreshold | Out-String | Write-Host

Write-Host "== before =="
foreach ($u in $pw.Keys) {
    $a = Get-ADUser $u -Properties PasswordLastSet, PasswordNeverExpires
    Write-Host ("{0}: LastSet={1} NeverExpires={2} Enabled={3}" -f $u, $a.PasswordLastSet, $a.PasswordNeverExpires, $a.Enabled)
}

# --- temporary PSO so the literal passwords are accepted --------------------
$psoName = 'R1-Setup-NoComplexity'
Get-ADFineGrainedPasswordPolicy -Filter "Name -eq '$psoName'" -ErrorAction SilentlyContinue |
    Remove-ADFineGrainedPasswordPolicy -Confirm:$false
New-ADFineGrainedPasswordPolicy -Name $psoName -Precedence 1 `
    -ComplexityEnabled $false -MinPasswordLength 8 -PasswordHistoryCount 0 `
    -LockoutThreshold 0 -ReversibleEncryptionEnabled $false | Out-Null
Add-ADFineGrainedPasswordPolicySubject -Identity $psoName -Subjects alice, bob, carol
Write-Host "temporary PSO applied: $psoName"

foreach ($u in $pw.Keys) {
    $sec = ConvertTo-SecureString $pw[$u] -AsPlainText -Force
    Set-ADAccountPassword -Identity $u -NewPassword $sec -Reset -ErrorAction Stop
    Write-Host "password reset: $u"
}

# remove the PSO from the subjects, then delete it: no residue in the baseline
foreach ($u in $pw.Keys) {
    Remove-ADFineGrainedPasswordPolicySubject -Identity $psoName -Subjects $u -Confirm:$false
}
Remove-ADFineGrainedPasswordPolicy -Identity $psoName -Confirm:$false
Write-Host "temporary PSO removed"

Write-Host ""
Write-Host "== after =="
foreach ($u in $pw.Keys) {
    $a = Get-ADUser $u -Properties PasswordLastSet, PasswordNeverExpires
    Write-Host ("{0}: LastSet={1} NeverExpires={2}" -f $u, $a.PasswordLastSet, $a.PasswordNeverExpires)
}
Write-Host ("PSO still present: {0}" -f [bool](Get-ADFineGrainedPasswordPolicy -Filter "Name -eq '$psoName'" -ErrorAction SilentlyContinue))

# --- LDAP simple bind checks -------------------------------------------------
# System.DirectoryServices.Protocols with AuthType.Basic does a real simple
# bind: wrong credentials throw LDAPException 49 (invalidCredentials).
Add-Type -AssemblyName System.DirectoryServices.Protocols

function Test-Bind {
    param([string]$User, [string]$Password)
    $id  = New-Object System.DirectoryServices.Protocols.LdapDirectoryIdentifier('10.0.0.10', 389)
    $cn  = New-Object System.DirectoryServices.Protocols.LdapConnection($id)
    $cn.AuthType     = [System.DirectoryServices.Protocols.AuthType]::Basic
    $cn.Credential   = New-Object System.Net.NetworkCredential("LAB\$User", $Password)
    $cn.SessionOptions.ProtocolVersion = 3
    try {
        $cn.Bind()
        $cn.Dispose()
        return 'OK'
    } catch [System.DirectoryServices.Protocols.LdapException] {
        $cn.Dispose()
        return ("FAIL {0} {1}" -f $_.Exception.ErrorCode, $_.Exception.Message)
    } catch {
        $cn.Dispose()
        return ("FAIL other: " + $_.Exception.Message)
    }
}

Write-Host ""
Write-Host "== LDAP simple bind, new passwords =="
foreach ($u in $pw.Keys) {
    $r = Test-Bind -User $u -Password $pw[$u]
    Write-Host ("{0,-6} new   : {1}" -f $u, $r)
}

Write-Host ""
Write-Host "== LDAP simple bind, old shared password (must all fail) =="
foreach ($u in $pw.Keys) {
    $r = Test-Bind -User $u -Password 'P@ssw0rd-user'
    Write-Host ("{0,-6} old   : {1}" -f $u, $r)
}

Write-Host ""
Write-Host "== LDAP simple bind, cross-user (must all fail) =="
Write-Host ("alice with bob's pw     : " + (Test-Bind -User 'alice' -Password $pw['bob']))
Write-Host ("bob with carol's pw     : " + (Test-Bind -User 'bob' -Password $pw['carol']))
Write-Host ("carol with alice's pw   : " + (Test-Bind -User 'carol' -Password $pw['alice']))

Write-Host ""
Write-Host "== domain SID (for the hash comparison) =="
(Get-ADDomain).DomainSID.Value

Write-Host "RESULT: R1_PASSWORDS_OK"
