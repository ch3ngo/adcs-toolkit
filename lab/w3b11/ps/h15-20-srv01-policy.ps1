<#
h15-20-srv01-policy.ps1
Configures the client-side precondition: a CEP policy server and machine
autoenrollment, the same registry shape the GPO writes. Prints the state.
#>
$ErrorActionPreference='Continue'
Write-Host "=== h15-20-srv01-policy on $env:COMPUTERNAME ==="
$ps = 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\PolicyServers\ESC'
New-Item -Path $ps -Force | Out-Null
New-ItemProperty -Path $ps -Name 'PolicyServerUrl' -Value 'https://ca01.lab.local/ADPolicyProvider_CEP_Kerberos/service.svc/CEP' -PropertyType String -Force | Out-Null
New-ItemProperty -Path $ps -Name 'PolicyServerPriority' -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path $ps -Name 'PolicyServerUrlFlags' -Value 0 -PropertyType DWord -Force | Out-Null
$ae = 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\AutoEnrollment'
New-Item -Path $ae -Force | Out-Null
New-ItemProperty -Path $ae -Name 'Enabled' -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path $ae -Name 'AEPolicy' -Value 7 -PropertyType DWord -Force | Out-Null
Get-ItemProperty $ps | Format-List
Get-ItemProperty $ae | Format-List
Write-Host '--- DNS resolution ---'
Resolve-DnsName kali01.lab.local -ErrorAction SilentlyContinue | Select-Object Name,IPAddress | Format-Table -AutoSize
Write-Host '--- TLS reachability to the rogue endpoint ---'
try {
  $r = Invoke-WebRequest -Uri 'https://kali01.lab.local:8443/' -UseBasicParsing -TimeoutSec 10
  Write-Host "GET / -> $($r.StatusCode)"
} catch { Write-Host "GET / -> $($_.Exception.Message)" }
Write-Host 'RESULT: H15_SRV01_POLICY_OK'
