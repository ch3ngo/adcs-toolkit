<#
92-fix-webenrollment.ps1
Completes the Certification Authority Web Enrollment (certsrv) configuration on
CA01 and verifies it over HTTP.

Why: the first pass ran Install-AdcsWebEnrollment before the CA itself was
configured, which leaves the virtual directory present but answering 404.
Re-running it now that the CA exists fixes the binding.

Run as LAB\Administrator (scheduled task), because the ADCS deployment cmdlets
need Enterprise Admin rights to touch the CA configuration.
#>

$ErrorActionPreference = 'Stop'
$Out = 'C:\lab\export'
New-Item -ItemType Directory -Force -Path $Out, 'C:\lab\logs' | Out-Null
Start-Transcript -Path 'C:\lab\logs\92-webenrollment.log' -Append | Out-Null

Write-Host "=== 92-fix-webenrollment on $env:COMPUTERNAME ==="

Write-Host "--- before ---"
Get-WebVirtualDirectory -Site 'Default Web Site' -ErrorAction SilentlyContinue |
    Select-Object Name, Path | Format-Table -AutoSize | Out-String | Write-Host

Import-Module ADCSDeployment -ErrorAction Stop
Install-AdcsWebEnrollment -Force -ErrorAction Stop

if (-not (Get-Service W3SVC).Status -eq 'Running') { Start-Service W3SVC }
iisreset /noforce | Out-Null

Write-Host "--- after ---"
Get-WebVirtualDirectory -Site 'Default Web Site' -ErrorAction SilentlyContinue |
    Select-Object Name, Path | Format-Table -AutoSize | Out-String | Write-Host
Get-WebBinding -Name 'Default Web Site' -ErrorAction SilentlyContinue |
    Select-Object protocol, bindingInformation | Format-Table -AutoSize | Out-String | Write-Host

$ok = $false
for ($i = 0; $i -lt 5 -and -not $ok; $i++) {
    try {
        $r = Invoke-WebRequest -Uri 'http://localhost/certsrv/' -UseBasicParsing -TimeoutSec 20
        Write-Host "certsrv HTTP status: $($r.StatusCode)"
        $ok = ($r.StatusCode -eq 200)
    } catch {
        Write-Host "certsrv attempt $($i+1) failed: $($_.Exception.Message)"
        Start-Sleep -Seconds 10
    }
}

"certsrv_ok=$ok" | Out-File -FilePath "$Out\certsrv-http-status.txt" -Encoding utf8
if ($ok) { Write-Host "RESULT: WEBENROLL_OK" } else { Write-Host "RESULT: WEBENROLL_FAILED"; exit 1 }
Stop-Transcript | Out-Null
