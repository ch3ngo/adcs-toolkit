<#
2B-08-srv01-ndes-probe.ps1
Wave 2B: probe the NDES endpoints on SRV01 with raw HTTP so the exact status
line, headers and body are captured.
  - GET  /certsrv/mscep/mscep.dll?operation=GetCACaps   expect 200 + capabilities
  - GET  /certsrv/mscep/mscep.dll?operation=GetCACert   expect 200 + PKCS#7
  - GET  /certsrv/mscep_admin/                          expect 401 + challenge
  - POST /certsrv/mscep_admin/                          expected shape of the
    challenge-password request without credentials

Run on SRV01 as Administrator. Read-only against IIS.
#>

param(
    [string]$Mac,
    [string]$BaseUrl = 'http://srv01.lab.local'
)

$ErrorActionPreference = 'Stop'
$exp = 'C:\lab\export'
New-Item -ItemType Directory -Force -Path $exp | Out-Null
Write-Host "=== 2B-08-srv01-ndes-probe on $env:COMPUTERNAME ==="

function Invoke-RawHttp {
    param([string]$Method, [string]$Url)
    $out = @()
    $out += "=== $Method $Url ==="
    [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
    $req = [System.Net.HttpWebRequest]::Create($Url)
    $req.Method = $Method
    $req.AllowAutoRedirect = $false
    $req.Timeout = 30000
    $req.UserAgent = 'intunehunt-lab-probe'
    if ($Method -eq 'POST') {
        $req.ContentType = 'application/x-www-form-urlencoded'
        $body = [System.Text.Encoding]::ASCII.GetBytes('Mode=newPassword')
        $req.ContentLength = $body.Length
        $s = $req.GetRequestStream(); $s.Write($body, 0, $body.Length); $s.Close()
    }
    try {
        $resp = $req.GetResponse()
        $out += ("status: {0} {1}" -f [int]$resp.StatusCode, $resp.StatusCode)
        foreach ($h in $resp.Headers.AllKeys) { $out += ("header: {0}: {1}" -f $h, $resp.Headers[$h]) }
        $ms = New-Object System.IO.MemoryStream
        $resp.GetResponseStream().CopyTo($ms)
        $bytes = $ms.ToArray()
        $out += ("body_bytes: {0}" -f $bytes.Length)
        $text = [System.Text.Encoding]::ASCII.GetString($bytes)
        $out += 'body:'
        $out += ($text -split "`n" | Select-Object -First 40)
    } catch [System.Net.WebException] {
        $r = $_.Exception.Response
        if ($null -ne $r) {
            $out += ("status: {0} {1}" -f [int]$r.StatusCode, $r.StatusCode)
            foreach ($h in $r.Headers.AllKeys) { $out += ("header: {0}: {1}" -f $h, $r.Headers[$h]) }
            try {
                $sr = New-Object System.IO.StreamReader($r.GetResponseStream())
                $body = $sr.ReadToEnd()
                $out += 'body:'
                $out += ($body -split "`n" | Select-Object -First 20)
            } catch { }
        } else {
            $out += ("exception: {0}" -f $_.Exception.Message)
        }
    }
    return $out
}

$lines = @()
$lines += 'NDES endpoint probe, lab.local. Raw HttpWebRequest output.'
$lines += ("host: {0}  time: {1}" -f $env:COMPUTERNAME, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
$lines += ''
$lines += Invoke-RawHttp -Method 'GET' -Url "$BaseUrl/certsrv/mscep/mscep.dll?operation=GetCACaps"
$lines += ''
$lines += Invoke-RawHttp -Method 'GET' -Url "$BaseUrl/certsrv/mscep/mscep.dll?operation=GetCACert"
$lines += ''
$lines += Invoke-RawHttp -Method 'GET' -Url "$BaseUrl/certsrv/mscep_admin/"
$lines += ''
$lines += Invoke-RawHttp -Method 'POST' -Url "$BaseUrl/certsrv/mscep_admin/"

Set-Content -Path "$exp\2B-ndes-probe.txt" -Value ($lines -join [Environment]::NewLine) -Encoding UTF8
$lines | ForEach-Object { Write-Host $_ }

# Machine-readable summary.
$caps200 = ($lines | Select-String -Pattern 'status: 200' -Context 0,0) -and (($lines -join "`n") -match 'GetCACaps')
$admin401 = ($lines -join "`n") -match 'mscep_admin/[\s\S]{0,400}status: 401'
$summary = @(
    "GetCACaps_200=$([bool]($lines -join "`n" -match 'GetCACaps[\s\S]{0,300}status: 200'))"
    "mscep_admin_401=$admin401"
)
$summary | ForEach-Object { Write-Host "  $_" }
Set-Content -Path "$exp\2B-ndes-probe-summary.txt" -Value ($summary -join [Environment]::NewLine) -Encoding UTF8
Write-Host "RESULT: NDES_PROBE_DONE"
