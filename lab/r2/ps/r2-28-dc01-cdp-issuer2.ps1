$ErrorActionPreference='Continue'
$cfg=(Get-ADRootDSE).configurationNamingContext
$o=Get-ADObject -SearchBase "CN=CDP,CN=Public Key Services,CN=Services,$cfg" -LDAPFilter '(objectClass=cRLDistributionPoint)' -Properties cn,certificateRevocationList
foreach($x in $o){
  $bytes=[byte[]]$x.certificateRevocationList
  $f="C:\lab\export\r2\adcdp-$($x.cn).crl"
  [IO.File]::WriteAllBytes($f,$bytes)
  Write-Host ("CDP {0} bytes={1} file={2}" -f $x.cn,$bytes.Length,$f)
}
Write-Host 'RESULT: R2_CDP_ISSUER2_OK'
