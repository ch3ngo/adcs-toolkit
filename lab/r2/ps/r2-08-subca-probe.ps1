$cfg=(Get-ADRootDSE).configurationNamingContext
$tpl="CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
foreach($n in @('SubCA','Subordinate Certification Authority')){
  $dn="CN=$n,$tpl"
  "== $dn"
  try{ $o=Get-ADObject $dn -Properties * -ErrorAction Stop
    "displayName=$($o.displayName) objectClass=$($o.objectClass -join ',') flags=0x{0:X} schema={1} oid={2} nameFlag=0x{3:X}" -f [int]$o.flags,$o.'msPKI-Template-Schema-Version',$o.'msPKI-Cert-Template-OID',[int]$o.'msPKI-Certificate-Name-Flag'
  }catch{"NOT PRESENT: $($_.Exception.Message)"}
}
"== CA certificateTemplates =="
$ca=Get-ADObject "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg" -Properties certificateTemplates
$ca.certificateTemplates | Sort-Object
