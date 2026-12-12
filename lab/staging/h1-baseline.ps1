$cfg = (Get-ADRootDSE).configurationNamingContext
$base = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
Get-ADObject -SearchBase $base -Filter * -Properties flags,displayName,revision,msPKI-Template-Schema-Version |
  Where-Object { $_.displayName -match 'H1|H2|SubCA|ESC4' } |
  Select-Object Name,displayName,flags,revision,'msPKI-Template-Schema-Version' | Format-Table -AutoSize
"--- CA published templates ---"
$ca = Get-ADObject -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg" -Filter {name -eq 'LAB-CA01-CA'} -Properties certificateTemplates
$ca.certificateTemplates | Where-Object { $_ -match 'H1|H2|SubCA|ESC4' }
"--- count ---"
$ca.certificateTemplates.Count
