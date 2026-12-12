<#
W3-13-ca01-make-fixtures.ps1
Wave 3: replace the synthetic detection fixtures for the ESC1/ESC2/ESC3
Sigma rules with real events captured on this CA.

Rules and what they need:
  adcs_esc1_request_san_attribute            4886 with a SAN attribute (positive)
                                             4886 without one (negative)
  adcs_esc1_esc3_issued_with_supplied_san    4887 with a SAN attribute (positive)
                                             4887 without one (negative)
  adcs_esc2_any_purpose_eku_template         4898 whose TemplateContent carries
                                             2.5.29.37.0 (positive), and one
                                             that does not (negative)

Writes C:\lab\export\fixtures\<rule>\{positive,negative}.json. Copy the tree into
detections/tests/fixtures/ afterwards.
#>

param(
    [string]$Mac,
    [string]$OutRoot = 'C:\lab\export\fixtures',
    [string]$Rule1 = 'adcs_esc1_request_san_attribute',
    [string]$Rule2 = 'adcs_esc1_esc3_issued_with_supplied_san',
    [string]$Rule3 = 'adcs_esc2_any_purpose_eku_template'
)

$ErrorActionPreference = 'Stop'
$conv = 'C:\lab\Convert-AdcsEventToFixture.ps1'
if (-not (Test-Path $conv)) { throw "converter missing at $conv" }

$start = (Get-Date).AddHours(-3)
$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s); Write-Host $s }

L "=== W3-13 fixtures on $env:COMPUTERNAME at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ==="

function Pick {
    param([int]$Id, [scriptblock]$Filter)
    Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$Id; StartTime=$start} -ErrorAction Stop |
        Where-Object $Filter | Sort-Object RecordId -Descending | Select-Object -First 1
}

# 4886 / 4887 with a SAN attribute, and without one. The SAN text differs by
# client (Certipy writes 'SAN:upn=', Certify writes no SAN at all), so the
# positive is deliberately the Certipy shape and the negative a plain request.
$e4886pos = Pick 4886 { $_.ToXml() -match 'SAN:upn=' }
$e4886neg = Pick 4886 { $_.ToXml() -notmatch 'SAN:upn=' }
$e4887pos = Pick 4887 { $_.ToXml() -match 'SAN:upn=' }
$e4887neg = Pick 4887 { $_.ToXml() -notmatch 'SAN:upn=' }

# Any Purpose 4898: ESC2-AnyPurpose carries 2.5.29.37.0, a normal template does not.
$e4898all = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4898; StartTime=$start} -ErrorAction Stop
$e4898pos = $e4898all | Where-Object { $_.ToXml() -match '2\.5\.29\.37\.0' } | Sort-Object RecordId -Descending | Select-Object -First 1
$e4898neg = $e4898all | Where-Object { $_.ToXml() -notmatch '2\.5\.29\.37\.0' } | Sort-Object RecordId -Descending | Select-Object -First 1

foreach ($pair in @(
    @{ Rule=$Rule1; Kind='positive'; Event=$e4886pos },
    @{ Rule=$Rule1; Kind='negative'; Event=$e4886neg },
    @{ Rule=$Rule2; Kind='positive'; Event=$e4887pos },
    @{ Rule=$Rule2; Kind='negative'; Event=$e4887neg },
    @{ Rule=$Rule3; Kind='positive'; Event=$e4898pos },
    @{ Rule=$Rule3; Kind='negative'; Event=$e4898neg }
)) {
    if (-not $pair.Event) { L ("MISSING: {0} {1}" -f $pair.Rule, $pair.Kind); continue }
    $dir = Join-Path $OutRoot $pair.Rule
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $file = Join-Path $dir ("{0}.json" -f $pair.Kind)
    & $conv -RecordId $pair.Event.RecordId -Rule $pair.Rule -Kind $pair.Kind -OutFile $file
    L ("{0,-42} {1,-8} record={2} {3}" -f $pair.Rule, $pair.Kind, $pair.Event.RecordId, $pair.Event.TimeCreated)
}

L ''
$out | Set-Content -Path 'C:\lab\export\W3-13-fixtures.txt' -Encoding UTF8
L 'RESULT: FIXTURES_DONE'
