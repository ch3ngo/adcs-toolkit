<#
h13-90-evidence-dc.ps1  (run on DC01)
Chain status of the revoked certificate as the DC computes it, plus KDC
revocation events and the PKINIT 4768 rows.
#>
$ErrorActionPreference='Continue'
$o = 'C:\lab\out\h13-dc.txt'
New-Item -ItemType Directory -Force 'C:\lab\out' | Out-Null
function W($s){ $s | Out-File -FilePath $o -Append -Encoding utf8 }
Remove-Item $o -ErrorAction SilentlyContinue
W "=== H13 DC01 evidence $(Get-Date -Format o) ==="
W '--- certutil -verify -urlfetch C:\lab\revctl.cer (revoked cert) ---'
(& certutil -verify -urlfetch 'C:\lab\revctl.cer' 2>&1) | Select-String -Pattern 'dwErrorStatus|IS_REVOKED|RevocationFreshness|Base CRL|Delta CRL|Verified "Certificate' | ForEach-Object { W $_.Line.Trim() }
W '--- certutil -verify C:\lab\norev.cer (no CDP) ---'
(& certutil -verify -urlfetch 'C:\lab\norev.cer' 2>&1) | Select-String -Pattern 'dwErrorStatus|IS_REVOKED|revocation|Verified ' | ForEach-Object { W $_.Line.Trim() }
W '--- KDC event 21 (System) since 09:00Z ---'
Get-WinEvent -FilterHashtable @{LogName='System'; Id=21; StartTime=(Get-Date).AddMinutes(-120)} -ErrorAction SilentlyContinue |
  ForEach-Object { W ("{0} :: {1}" -f $_.TimeCreated, ($_.Message -replace "`r?`n",' ')) }
W '--- 4768 rows with PreAuthType 16 (PKINIT), last 120 min ---'
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4768; StartTime=(Get-Date).AddMinutes(-120)} -ErrorAction SilentlyContinue |
  ForEach-Object {
    $x=[xml]$_.ToXml(); $d=@{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name]=$_.'#text' }
    if ($d['PreAuthType'] -ne '2') { W ("{0} USER {1} PREAUTH {2} STATUS {3}" -f $_.TimeCreated,$d['TargetUserName'],$d['PreAuthType'],$d['Status']) }
  }
W 'RESULT: H13_DC_EVIDENCE_OK'
Write-Host "wrote $o"
