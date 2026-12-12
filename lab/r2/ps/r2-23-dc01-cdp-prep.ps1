$ErrorActionPreference='Continue'
$out='C:\lab\export\r2\23-cdp-prep.txt'
$L=New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $L.Add($s); Write-Host $s }
Say ("== fresh boot at {0} ==" -f (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
$cache='C:\Windows\System32\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache'
Say "== crypt32 cache before =="
if (Test-Path $cache) { Get-ChildItem $cache -Recurse -File -EA SilentlyContinue | Measure-Object Length -Sum | ForEach-Object { Say ("files={0} bytes={1}" -f $_.Count,$_.Sum) } } else { Say 'cache absent' }
Get-ChildItem $cache -Recurse -File -EA SilentlyContinue | ForEach-Object { Say ("  {0} {1}" -f $_.Name,$_.Length) }
Remove-Item (Join-Path $cache 'Content') -Recurse -Force -EA SilentlyContinue
Remove-Item (Join-Path $cache 'MetaData') -Recurse -Force -EA SilentlyContinue
Say "== crypt32 cache after =="
Get-ChildItem $cache -Recurse -File -EA SilentlyContinue | Measure-Object Length -Sum | ForEach-Object { Say ("files={0} bytes={1}" -f $_.Count,$_.Sum) }
Say (certutil -urlcache '*' delete 2>&1 | Out-String)

Say "== add the sub CA to local NTAuth and local CA store (trust, isolate CDP) =="
Say (certutil -addstore -enterprise NTAuth C:\lab\sub.der 2>&1 | Out-String)
Say (certutil -addstore CA C:\lab\sub.der 2>&1 | Out-String)
Say "== local NTAuth store =="
Say (certutil -store -enterprise NTAuth 2>&1 | Out-String)
Say "== AD CDP container (CRLs published in AD) =="
$cfg=(Get-ADRootDSE).configurationNamingContext
Get-ADObject -SearchBase "CN=CDP,CN=Public Key Services,CN=Services,$cfg" -LDAPFilter '(objectClass=cRLDistributionPoint)' -Properties cn,certificateRevocationList |
  ForEach-Object { Say ("CDP object {0}: entries={1}" -f $_.cn, @($_.certificateRevocationList).Count) }
Say "== KDC restart =="
Restart-Service kdc -Force; Start-Sleep 5
Say ((Get-Service kdc).Status)
Say 'RESULT: R2_CDP_PREP_OK'
$L -join "`r`n" | Set-Content $out -Encoding UTF8
