<#
w3b12-22-dc01-create-late.ps1
Item 16, "certificate predates the account" cell.

The certificate for r1late@lab.local was already issued (notBefore passed in
-CertNotBefore). To make the account genuinely newer than the certificate by
more than the KDC's backdating tolerance, the DC clock is moved forward for the
duration of the New-ADUser call and restored immediately afterwards. The
resulting whenCreated is what the KDC compares against the certificate's
issuance time.

  -CertNotBefore "2026-12-03T12:06:35Z"
#>

param([string]$CertNotBefore = '2026-12-03T12:06:35Z')

$ErrorActionPreference = 'Stop'
$certTime = [datetime]::Parse($CertNotBefore).ToUniversalTime()
Write-Host ("certificate notBefore = {0} UTC" -f $certTime.ToString('dd/MM/yyyy HH:mm:ss'))
Write-Host ("DC time now           = {0} UTC" -f (Get-Date).ToUniversalTime().ToString('dd/MM/yyyy HH:mm:ss'))

$sam = 'r1late'
if (Get-ADUser -Filter "sAMAccountName -eq '$sam'" -ErrorAction SilentlyContinue) {
    Remove-ADUser -Identity $sam -Confirm:$false
    Start-Sleep -Seconds 2
}

$orig = Get-Date
$shift = [timespan]::FromHours(3)
$created = $null
for ($attempt = 1; $attempt -le 3; $attempt++) {
    Set-Date -Date ($orig.Add($shift)) | Out-Null
    try {
        New-ADUser -Name 'R1-Late' -SamAccountName $sam -UserPrincipalName 'r1late@lab.local' `
            -DisplayName 'R1-Late' -Enabled $true `
            -AccountPassword (ConvertTo-SecureString 'R1!Late2026' -AsPlainText -Force) `
            -PasswordNeverExpires $true -Path 'CN=Users,DC=lab,DC=local' -ErrorAction Stop
        $created = $true
    } catch {
        Write-Host ("attempt {0}: New-ADUser failed: {1}" -f $attempt, $_.Exception.Message)
    }
    Set-Date -Date $orig | Out-Null
    if ($created) { break }
    Start-Sleep -Seconds 3
}

Start-Sleep -Seconds 2
$u = Get-ADUser $sam -Properties whenCreated, userPrincipalName, objectSid
Write-Host ("clock now (restored)  = {0} UTC" -f (Get-Date).ToUniversalTime().ToString('dd/MM/yyyy HH:mm:ss'))
Write-Host ("account whenCreated   = {0} UTC" -f $u.whenCreated.ToUniversalTime().ToString('dd/MM/yyyy HH:mm:ss'))
Write-Host ("account UPN           = {0}" -f $u.userPrincipalName)
Write-Host ("account SID           = {0}" -f $u.objectSid.Value)
$delta = ($u.whenCreated.ToUniversalTime() - $certTime).TotalMinutes
Write-Host ("delta (account - cert) = {0:N1} minutes" -f $delta)
Write-Host "RESULT: R1_CREATELATE_DONE"
