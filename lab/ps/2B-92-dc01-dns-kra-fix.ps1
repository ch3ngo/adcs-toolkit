<#
2B-92-dc01-dns-kra-fix.ps1
Wave 2B recovery: two things that block enrollment after the power loss.

1. Stale DNS A records. Each guest re-registered its NAT address (10.0.0.15)
   and CA01 also left an APIPA address (169.254.x) on the host-only record
   after the unclean shutdown. dc01.lab.local therefore resolved to 10.0.0.15 as
   well as 10.0.0.10, which sends Kerberos and LDAP to an unreachable
   address. The stale records are removed and the resulting zone is printed.

2. KRA publication. A KRA certificate must exist in
   CN=KRA,CN=Public Key Services,CN=Services,<config> for a client to build the
   CMC archival request. The CA-side registration (KRACertCount) is not enough:
   without the AD object the client sends a plain PKCS#10 and the CA rejects it
   with 0x80094804 CERTSRV_E_ARCHIVED_KEY_REQUIRED. The container is listed and,
   if the KRA certificate issued to Administrator is missing, it is published
   from the CA store.

Read-mostly: only stale DNS records are deleted and only a missing KRA object is
published. Re-runnable.

Run on DC01 (the local Administrator is the domain Administrator there).
#>

param(
    [string]$Mac,
    [string]$Zone = 'lab.local',
    [string]$CAName = 'LAB-CA01-CA',
    [string]$CAHost = 'CA01.lab.local'
)

$ErrorActionPreference = 'Stop'
$exp = 'C:\lab\export'
$kraDir = 'C:\lab\kra'
New-Item -ItemType Directory -Force -Path $exp, $kraDir | Out-Null
Write-Host "=== 2B-92-dc01-dns-kra-fix on $env:COMPUTERNAME ==="

$report = New-Object System.Collections.Generic.List[string]
function Rec { param([string]$s) $report.Add($s); Write-Host "  $s" }

# ------------------------------------------------------------------- DNS ---
Write-Host ''
Write-Host '== DNS A records before ==' -ForegroundColor Cyan
$before = Get-DnsServerResourceRecord -ZoneName $Zone -RRType A -ErrorAction Stop |
    Select-Object HostName, @{ n = 'IPv4'; e = { $_.RecordData.IPv4Address.IPAddressToString } }, Timestamp
foreach ($r in $before) { Rec ("{0} -> {1} (timestamp {2})" -f $r.HostName, $r.IPv4, $r.Timestamp) }

$stale = @('10.0.0.15')
Write-Host ''
Write-Host '== removing stale records ==' -ForegroundColor Cyan
$removed = 0
foreach ($r in $before) {
    $ip = $r.IPv4
    $isStale = ($stale -contains $ip) -or ($ip -like '169.254.*')
    if (-not $isStale) { continue }
    $rec = Get-DnsServerResourceRecord -ZoneName $Zone -Name $r.HostName -RRType A |
        Where-Object { $_.RecordData.IPv4Address.IPAddressToString -eq $ip }
    foreach ($one in $rec) {
        Remove-DnsServerResourceRecord -ZoneName $Zone -InputObject $one -Force
        Rec ("removed A {0} -> {1}" -f $r.HostName, $ip)
        $removed++
    }
}
Rec "removed_count=$removed"

Write-Host ''
Write-Host '== DNS A records after ==' -ForegroundColor Cyan
$after = Get-DnsServerResourceRecord -ZoneName $Zone -RRType A |
    Select-Object HostName, @{ n = 'IPv4'; e = { $_.RecordData.IPv4Address.IPAddressToString } }
foreach ($r in $after) { Rec ("{0} -> {1}" -f $r.HostName, $r.IPv4) }

Write-Host ''
Write-Host '== resolution after ==' -ForegroundColor Cyan
foreach ($h in @('dc01.lab.local', 'ca01.lab.local', 'srv01.lab.local', 'lab.local')) {
    try {
        $addrs = [System.Net.Dns]::GetHostAddresses($h) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } |
            ForEach-Object { $_.IPAddressToString }
        Rec ("{0} -> {1}" -f $h, ($addrs -join ','))
    } catch {
        Rec ("{0} -> RESOLVE FAILED {1}" -f $h, $_.Exception.Message)
    }
}

# ------------------------------------------------------------------- KRA ---
Write-Host ''
Write-Host '== AD KRA container ==' -ForegroundColor Cyan
$cfg = (Get-ADRootDSE).configurationNamingContext
$kraBase = "CN=KRA,CN=Public Key Services,CN=Services,$cfg"
$kraObjs = @()
try {
    $kraObjs = @(Get-ADObject -SearchBase $kraBase -Filter * -Properties cACertificate, displayName, whenCreated -ErrorAction Stop)
} catch {
    Rec "KRA container read failed: $($_.Exception.Message)"
}
Rec "kra_object_count=$($kraObjs.Count)"
foreach ($o in $kraObjs) {
    $certs = @($o.cACertificate)
    Rec ("{0} dn={1} certs={2}" -f $o.Name, $o.DistinguishedName, $certs.Count)
    foreach ($c in $certs) {
        $x = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, $c)
        Rec ("  subject={0} thumb={1} notAfter={2}" -f $x.Subject, $x.Thumbprint, $x.NotAfter)
    }
}

$hasAdminKra = $false
foreach ($o in $kraObjs) {
    foreach ($c in @($o.cACertificate)) {
        $x = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, $c)
        if ($x.Subject -like '*CN=Administrator*') { $hasAdminKra = $true }
    }
}

if (-not $hasAdminKra) {
    Write-Host ''
    Write-Host '== publishing the Administrator KRA certificate to AD ==' -ForegroundColor Cyan
    # Read the KRA certificate straight from the CA configuration, export it and
    # publish it into CN=KRA. certutil -dspublish is the documented path; the
    # CA store copy is the same certificate that KRACertHash points at.
    $pem = (& certutil -config "$CAHost\$CAName" -CAInfo kra 2>&1) -join "`n"
    $b64 = ($pem -split "-----BEGIN CERTIFICATE-----")[1]
    if ($b64) {
        $b64 = ($b64 -split "-----END CERTIFICATE-----")[0] -replace '\s', ''
        $der = [Convert]::FromBase64String($b64)
        $kraCer = Join-Path $kraDir 'kra-ad.cer'
        [System.IO.File]::WriteAllBytes($kraCer, $der)
        Rec "kra cert exported: $kraCer ($($der.Length) bytes)"
        $pub = (& certutil -dspublish -f $kraCer KRA 2>&1) -join [Environment]::NewLine
        foreach ($l in ($pub -split "`n")) { Rec "  $l" }
    } else {
        R 'could not extract a KRA certificate from -CAInfo kra'
    }
    $kraObjs = @(Get-ADObject -SearchBase $kraBase -Filter * -Properties cACertificate -ErrorAction SilentlyContinue)
    Rec "kra_object_count_after=$($kraObjs.Count)"
}

Set-Content -Path "$exp\2B-dns-kra-fix.txt" -Value ($report -join [Environment]::NewLine) -Encoding UTF8
Write-Host ''
Write-Host "RESULT: DNS_KRA_FIX_DONE removed=$removed kraObjects=$($kraObjs.Count)"
