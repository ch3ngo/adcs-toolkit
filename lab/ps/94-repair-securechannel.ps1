<#
94-repair-securechannel.ps1
Re-establishes the machine account secure channel after the lab DNS cleanup.

Why: while lab.local and dc01.lab.local also resolved to 10.0.0.15 (DC01's NAT
address, unreachable from the member servers) the secure channel broke and
domain credential operations failed with 0x800706fd.

Run on a member server with the local Administrator account.
#>

param(
    [string]$Domain = 'lab.local',
    [string]$DomainUser = 'LAB\Administrator',
    [string]$DomainPass = 'P@ssw0rd'
)

$ErrorActionPreference = 'Stop'
ipconfig /flushdns | Out-Null

Write-Host "--- dns before repair ---"
Resolve-DnsName -Name $Domain -Server 10.0.0.10 -ErrorAction SilentlyContinue |
    Select-Object Name, IPAddress | Format-Table -AutoSize | Out-String | Write-Host

$cred = New-Object System.Management.Automation.PSCredential(
    $DomainUser, (ConvertTo-SecureString $DomainPass -AsPlainText -Force))

$ok = $false
for ($i = 0; $i -lt 3 -and -not $ok; $i++) {
    try {
        if (Test-ComputerSecureChannel) { $ok = $true; break }
        $ok = Test-ComputerSecureChannel -Repair -Credential $cred
    } catch {
        Write-Host "repair attempt $($i+1) failed: $($_.Exception.Message)"
        Start-Sleep -Seconds 10
    }
}

Write-Host "SECURECHANNEL=$ok"
if ($ok) {
    Write-Host "--- whoami on the domain ---"
    & whoami /fqdn
    Write-Host "RESULT: SECURECHANNEL_OK"
} else {
    Write-Host "RESULT: SECURECHANNEL_FAILED"
    exit 1
}
