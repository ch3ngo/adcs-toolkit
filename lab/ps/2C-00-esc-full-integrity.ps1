<#
2C-00-esc-full-integrity.ps1
Wave 2C gate 0: prove the esc-full snapshot is intact before branching.

Context: two agent sessions worked on wave 2B at the same time after the power
loss, and the CA01 esc-full snapshot was taken after a shutdown that may have
interrupted the other session. This script checks every milestone the branch
build depends on, on whichever host it runs.

Run on DC01, CA01 and SRV01. Read-only. Writes
C:\lab\export\2C-00-integrity-<host>.txt and prints the same text.

Checks:
  all     UBR, hostname
  DC01    CA reachable, 25 CATemplates incl NDES-Device/ESC-UserArchival,
          request rows 16 (archived, KRA hash) and 22 (issued), KRACertCount=1,
          msPKI-Enrollment-Servers both entries, DNS resolution
  CA01    CertSvc running, 25 CATemplates, request rows 16/22, KRA count 1,
          four CEP/CES vdirs, HTTPS 443 binding, enrollment server URLs
  SRV01   NDES GetCACaps 200
#>

$ErrorActionPreference = 'Continue'
$hostName = $env:COMPUTERNAME
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
function Section { param([string]$s) Say ''; Say "=== $s ===" }

New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null

Section "HOST"
Say "host=$hostName time=$(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"

Section "OS BUILD"
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Say ("ProductName={0}" -f $cv.ProductName)
Say ("CurrentBuild={0}.{1}" -f $cv.CurrentBuildNumber, $cv.UBR)

$caConfig = 'CA01.lab.local\LAB-CA01-CA'

function Get-CaTemplates {
    $out = & certutil -config $caConfig -CATemplates 2>&1 | Out-String
    $lines = ($out -split "`r?`n") | Where-Object { $_ -match '^[^:]+: .+ -- ' }
    $names = @()
    foreach ($l in $lines) {
        if ($l -match '^([^:]+):') { $names += $matches[1].Trim() }
    }
    return [pscustomobject]@{ Raw = $out; Names = $names }
}

function Get-CaView {
    param([int]$id)
    $out = & certutil -config $caConfig -view -restrict "RequestID=$id" 2>&1 | Out-String
    return $out
}

function Get-KraCount {
    $out = & certutil -config $caConfig -CAInfo kracount 2>&1 | Out-String
    return $out
}

# ---------------------------------------------------------------- DC01 ---
if ($hostName -eq 'DC01') {
    Section "CA REACHABILITY"
    $ping = & certutil -config $caConfig -ping 2>&1 | Out-String
    Say ($ping.Trim())
    Say ("ca_reachable={0}" -f ($ping -match 'ICertRequest2::GetCAProperty.*Success|Ping.*Success|completed successfully' -or $ping -notmatch 'Cannot|failed|error' ))

    Section "CATEMPLATES (remote)"
    $t = Get-CaTemplates
    Say ("template_count={0}" -f $t.Names.Count)
    foreach ($n in @('NDES-Device', 'ESC-UserArchival', 'ESC15-V1ESS', 'ESC1-SAN')) {
        Say ("template_{0}={1}" -f $n, ($t.Names -contains $n))
    }

    Section "REQUEST ROW 16"
    $r16 = Get-CaView 16
    Say ($r16.Trim())
    Say ("req16_issued={0}" -f ($r16 -match 'Issued'))
    Say ("req16_kra_hash={0}" -f ($r16 -match '78 75 26 57'))

    Section "REQUEST ROW 22"
    $r22 = Get-CaView 22
    Say ($r22.Trim())
    Say ("req22_issued={0}" -f ($r22 -match 'Issued'))

    Section "KRA COUNT"
    $k = Get-KraCount
    Say ($k.Trim())
    Say ("kracertcount_1={0}" -f ($k -match 'KRA cert count:\s*1'))

    Section "ENROLLMENT SERVERS"
    $cfg = (Get-ADRootDSE).configurationNamingContext
    $dn = "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"
    $obj = Get-ADObject -Identity $dn -Properties msPKI-Enrollment-Servers -ErrorAction SilentlyContinue
    $urls = @($obj.'msPKI-Enrollment-Servers')
    Say ("enrollment_server_entries={0}" -f $urls.Count)
    foreach ($u in $urls) { Say ("  entry={0}" -f ($u -replace "`n", '|')) }
    Say ("has_ces_kerberos={0}" -f (($urls -join ' ') -match 'CES_Kerberos'))
    Say ("has_ces_username={0}" -f (($urls -join ' ') -match 'CES_UsernamePassword'))

    Section "DNS"
    foreach ($h in @('dc01.lab.local', 'ca01.lab.local', 'srv01.lab.local', 'lab.local')) {
        try {
            $a = Resolve-DnsName -Name $h -Server 10.0.0.10 -Type A -ErrorAction Stop |
                Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress }
            Say ("{0} -> {1}" -f $h, ($a -join ','))
        } catch { Say ("{0} -> RESOLVE FAILED {1}" -f $h, $_.Exception.Message) }
    }
}

# ---------------------------------------------------------------- CA01 ---
if ($hostName -eq 'CA01') {
    Section "CERTSVC"
    $svc = Get-Service CertSvc -ErrorAction SilentlyContinue
    Say ("CertSvc_status={0}" -f $svc.Status)

    Section "CATEMPLATES (local)"
    $out = & certutil -CATemplates 2>&1 | Out-String
    $lines = ($out -split "`r?`n") | Where-Object { $_ -match '^[^:]+: .+ -- ' }
    $names = @()
    foreach ($l in $lines) { if ($l -match '^([^:]+):') { $names += $matches[1].Trim() } }
    Say ("template_count={0}" -f $names.Count)
    foreach ($n in @('NDES-Device', 'ESC-UserArchival', 'ESC15-V1ESS', 'ESC1-SAN')) {
        Say ("template_{0}={1}" -f $n, ($names -contains $n))
    }
    Say '--- raw tail ---'
    Say (($out -split "`r?`n" | Select-Object -Last 30) -join "`n")

    Section "REQUEST ROW 16"
    $r16 = & certutil -view -restrict "RequestID=16" 2>&1 | Out-String
    Say ($r16.Trim())
    Say ("req16_issued={0}" -f ($r16 -match 'Issued'))
    Say ("req16_kra_hash={0}" -f ($r16 -match '78 75 26 57'))

    Section "REQUEST ROW 22"
    $r22 = & certutil -view -restrict "RequestID=22" 2>&1 | Out-String
    Say ($r22.Trim())
    Say ("req22_issued={0}" -f ($r22 -match 'Issued'))

    Section "KRA COUNT"
    $k = & certutil -CAInfo kracount 2>&1 | Out-String
    Say ($k.Trim())
    Say ("kracertcount_1={0}" -f ($k -match 'KRA cert count:\s*1'))

    Section "VDIRS"
    Import-Module WebAdministration -ErrorAction SilentlyContinue
    $apps = Get-WebApplication -Site 'Default Web Site' -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty path
    foreach ($p in @('/ADPolicyProvider_CEP_Kerberos', '/ADPolicyProvider_CEP_UsernamePassword',
                     '/LAB-CA01-CA_CES_Kerberos', '/LAB-CA01-CA_CES_UsernamePassword')) {
        Say ("vdir_{0}={1}" -f $p, ($apps -contains $p))
    }
    Say '--- all web applications ---'
    $apps | ForEach-Object { Say ("  {0}" -f $_) }

    Section "BINDINGS"
    $bind = Get-WebBinding -ErrorAction SilentlyContinue | Select-Object protocol, bindingInformation, certificateHash
    foreach ($b in $bind) { Say ("binding={0} {1} cert={2}" -f $b.protocol, $b.bindingInformation, $b.certificateHash) }
    Say ("https_443={0}" -f (@($bind | Where-Object { $_.protocol -eq 'https' -and $_.bindingInformation -match ':443:' }).Count -ge 1))

    Section "ENROLLMENT SERVERS"
    $cfg = (Get-ADRootDSE).configurationNamingContext
    $dn = "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"
    $obj = Get-ADObject -Identity $dn -Properties msPKI-Enrollment-Servers -ErrorAction SilentlyContinue
    $urls = @($obj.'msPKI-Enrollment-Servers')
    Say ("enrollment_server_entries={0}" -f $urls.Count)
    foreach ($u in $urls) { Say ("  entry={0}" -f ($u -replace "`n", '|')) }
}

# --------------------------------------------------------------- SRV01 ---
if ($hostName -eq 'SRV01') {
    Section "NDES GetCACaps"
    try {
        $r = Invoke-WebRequest -Uri 'http://srv01.lab.local/certsrv/mscep/mscep.dll?operation=GetCACaps' -UseBasicParsing -TimeoutSec 30
        Say ("GetCACaps_status={0}" -f [int]$r.StatusCode)
        Say ("GetCACaps_body={0}" -f (($r.Content -replace "`r?`n", '|')))
    } catch {
        Say ("GetCACaps_FAILED={0}" -f $_.Exception.Message)
    }
    Section "MSCEP REGISTRY"
    $k = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography\MSCEP' -ErrorAction SilentlyContinue
    foreach ($n in @('EncryptionTemplate', 'SignatureTemplate', 'GeneralPurposeTemplate')) {
        Say ("{0}={1}" -f $n, $k.$n)
    }
    Section "IIS"
    (Get-Service W3SVC -ErrorAction SilentlyContinue) | ForEach-Object { Say ("W3SVC_status={0}" -f $_.Status) }
}

$outFile = "C:\lab\export\2C-00-integrity-$hostName.txt"
$report | Set-Content -Path $outFile -Encoding UTF8
Say ''
Say "WROTE $outFile"
