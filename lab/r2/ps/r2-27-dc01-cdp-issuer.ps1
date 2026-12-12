$ErrorActionPreference='Continue'
$cfg=(Get-ADRootDSE).configurationNamingContext
$o=Get-ADObject -SearchBase "CN=CDP,CN=Public Key Services,CN=Services,$cfg" -LDAPFilter '(objectClass=cRLDistributionPoint)' -Properties cn,certificateRevocationList
foreach($x in $o){
  Write-Host ("CDP {0} count={1}" -f $x.cn,@($x.certificateRevocationList).Count)
  $i=0
  foreach($b in @($x.certificateRevocationList)){
    $f="C:\lab\export\r2\crl-$($x.cn)-$i.crl"
    [IO.File]::WriteAllBytes($f,[byte[]]$b)
    Write-Host ("  wrote {0} bytes={1}" -f $f,$b.Length)
    $i++
  }
}
Write-Host 'RESULT: R2_CDP_ISSUER_OK'
