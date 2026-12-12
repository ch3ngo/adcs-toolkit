<#
2C-11-verify-patch.ps1
Wave 2C post-reboot verification of one patched host.

Checks UBR against the expected value, Get-HotFix, the file versions the
series uses (kdcsvc.dll, certsrv.exe, certpdef.dll, crypt32.dll, ntdsa.dll),
service state, disk, the SCBE registry value, and the health checks:
  DC01: dcdiag /q, certutil ping/CATemplates/KRA against CA01, DNS
  CA01: certutil ping/CATemplates/KRA, CertSvc

Writes C:\lab\export\2C-verify-<host>-<tag>.txt and prints the same text.
#>

param(
    [string]$Tag = 'branch',
    [int]$ExpectedUbr = 0
)

$ErrorActionPreference = 'Continue'
$hostName = $env:COMPUTERNAME
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
function Section { param([string]$s) Say ''; Say "=== $s ===" }
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null

Section 'HOST'
Say "host=$hostName tag=$Tag time=$(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"

Section 'BUILD'
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$ubr = [int]$cv.UBR
Say ("CurrentBuild={0}.{1}" -f $cv.CurrentBuildNumber, $ubr)
Say ("expected_ubr={0}" -f $ExpectedUbr)
Say ("UBR_MATCH={0}" -f ($ExpectedUbr -eq 0 -or $ubr -eq $ExpectedUbr))

Section 'HOTFIX'
$hf = @(Get-HotFix | Sort-Object InstalledOn | Select-Object HotFixID, Description, InstalledOn)
foreach ($h in $hf) { Say ("{0} {1} {2}" -f $h.HotFixID, $h.Description, $h.InstalledOn) }
Say ("hotfix_count={0}" -f $hf.Count)

Section 'FILE VERSIONS'
foreach ($f in @(
    "$env:SystemRoot\System32\kdcsvc.dll",
    "$env:SystemRoot\System32\certsrv.exe",
    "$env:SystemRoot\System32\certpdef.dll",
    "$env:SystemRoot\System32\crypt32.dll",
    "$env:SystemRoot\System32\ntdsa.dll"
)) {
    if (Test-Path $f) {
        $v = (Get-Item $f).VersionInfo
        Say ("{0} FileVersion={1}" -f (Split-Path $f -Leaf), $v.FileVersion)
    } else { Say ("{0} MISSING" -f (Split-Path $f -Leaf)) }
}

Section 'SERVICES'
foreach ($s in @('NTDS', 'DNS', 'CertSvc', 'W3SVC', 'Kdc', 'Netlogon')) {
    $svc = Get-Service $s -ErrorAction SilentlyContinue
    if ($svc) { Say ("{0}={1}/{2}" -f $s, $svc.Status, $svc.StartType) }
}

Section 'SCBE'
$val = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc' -Name 'StrongCertificateBindingEnforcement' -ErrorAction SilentlyContinue).StrongCertificateBindingEnforcement
if ($null -eq $val) { Say 'StrongCertificateBindingEnforcement=ABSENT' } else { Say ("StrongCertificateBindingEnforcement={0}" -f $val) }

Section 'DISK'
Get-PSDrive C | ForEach-Object { Say ("C_free_gb={0:N1}" -f ($_.Free/1GB)) }

Section 'HEALTH'
if ($hostName -eq 'DC01') {
    Say '--- dcdiag /q ---'
    $dcd = & dcdiag.exe /q 2>&1 | Out-String
    Say ($dcd.Trim())
    Say ("dcdiag_quiet_empty={0}" -f [string]::IsNullOrWhiteSpace($dcd))
}
$ca = 'CA01.lab.local\LAB-CA01-CA'
Say '--- certutil -ping ---'
Say ((& certutil.exe -config $ca -ping 2>&1 | Out-String).Trim())
Say '--- certutil -CATemplates count ---'
$tpl = (& certutil.exe -config $ca -CATemplates 2>&1 | Out-String)
$names = @(($tpl -split "`r?`n") | Where-Object { $_ -match '^[^:]+: .+ -- ' } | ForEach-Object { ($_ -split ':')[0].Trim() })
Say ("template_count={0}" -f $names.Count)
Say ("has_NDES-Device={0}" -f ($names -contains 'NDES-Device'))
Say ("has_ESC-UserArchival={0}" -f ($names -contains 'ESC-UserArchival'))
Say '--- certutil -CAInfo kracount ---'
Say ((& certutil.exe -config $ca -CAInfo kracount 2>&1 | Out-String).Trim())

Section 'DNS'
foreach ($h in @('dc01.lab.local', 'ca01.lab.local', 'srv01.lab.local')) {
    try {
        $a = @(Resolve-DnsName -Name $h -Server '10.0.0.10' -Type A -DnsOnly -ErrorAction Stop |
            Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress })
        Say ("{0} -> {1}" -f $h, ($a -join ','))
    } catch { Say ("{0} -> RESOLVE FAILED {1}" -f $h, $_.Exception.Message) }
}

Section 'VERDICT'
$ok = ($ExpectedUbr -eq 0 -or $ubr -eq $ExpectedUbr)
Say ("RESULT={0}" -f $(if ($ok) { 'UBR_MATCH' } else { 'UBR_MISMATCH' }))

$outFile = "C:\lab\export\2C-verify-$hostName-$Tag.txt"
$report | Set-Content -Path $outFile -Encoding UTF8
Say "WROTE $outFile"
