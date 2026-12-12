$ErrorActionPreference='Continue'
$cfg=(Get-ADRootDSE).configurationNamingContext
$dn="CN=LAB-CA01-CA,CN=CA01,CN=CDP,CN=Public Key Services,CN=Services,$cfg"
"== CDP object before =="
$o=Get-ADObject $dn -Properties certificateRevocationList
"entries=$(@($o.certificateRevocationList).Count) bytes=$(([byte[]]$o.certificateRevocationList).Length)"
Set-ADObject $dn -Clear certificateRevocationList
$o2=Get-ADObject $dn -Properties certificateRevocationList
"== after clear: present=$($null -ne $o2.certificateRevocationList) =="
$cache='C:\Windows\System32\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache'
Remove-Item (Join-Path $cache 'Content') -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $cache 'MetaData') -Recurse -Force -ErrorAction SilentlyContinue
"cache_cleared"
Restart-Service kdc -Force
Start-Sleep -Seconds 5
"kdc=$((Get-Service kdc).Status)"
"RESULT: R2_BREAK_CRL_OK"
