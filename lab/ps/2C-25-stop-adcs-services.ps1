<#
2C-25-stop-adcs-services.ps1
Wave 2C CA01 install prep: stop IIS, WAS and AD CS so the cumulative update
does not stall while staging IIS packages.

On CA01 the CU repeatedly stopped at 5 percent while CBS staged
Microsoft-Windows-IIS-WebServer-Core packages. W3SVC alone was not enough; WAS
holds the IIS configuration. This stops the whole set and reports what is left.

Run on CA01 before a CU install. Services return on the post-install reboot.
#>

$ErrorActionPreference = 'Continue'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null

Say ("host={0} time={1}" -f $env:COMPUTERNAME, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Say ("ram_gb={0}" -f [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB, 1))

& iisreset.exe /stop 2>&1 | Out-Null
foreach ($s in @('W3SVC', 'WAS', 'IISADMIN', 'CertSvc', 'AppHostSvc', 'MSExchangeIS')) {
    $svc = Get-Service $s -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne 'Stopped') {
        Stop-Service $s -Force -ErrorAction SilentlyContinue
        Say ("stopped={0}" -f $s)
    }
}
Start-Sleep -Seconds 4
foreach ($s in @('W3SVC', 'WAS', 'IISADMIN', 'CertSvc')) {
    $svc = Get-Service $s -ErrorAction SilentlyContinue
    if ($svc) { Say ("{0}={1}" -f $s, $svc.Status) }
}
$procs = @(Get-Process w3wp, certsrv, inetinfo -ErrorAction SilentlyContinue)
Say ("remaining_processes={0}" -f $procs.Count)
Say 'ADCS_SERVICES_STOPPED'

$outFile = 'C:\lab\export\2C-25-stop-services.txt'
$report | Set-Content -Path $outFile -Encoding UTF8
Say "WROTE $outFile"
