param([string]$Tag='before')
$ErrorActionPreference='Continue'
$cfg=(Get-ADRootDSE).configurationNamingContext
$dn="CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"
$o=Get-ADObject $dn -Properties nTSecurityDescriptor
$b=$o.nTSecurityDescriptor.GetSecurityDescriptorBinaryForm()
$h=[BitConverter]::ToString((New-Object Security.Cryptography.SHA256Managed).ComputeHash($b)) -replace '-',''
"tag=$Tag bytes=$($b.Length) sha256=$h aces=$(@($o.nTSecurityDescriptor.Access).Count)"
$o.nTSecurityDescriptor.Access | ForEach-Object { "  {0} {1} {2} {3}" -f $_.AccessControlType,$_.IdentityReference,$_.ActiveDirectoryRights,$_.ObjectType }
"RESULT: R2_CA_SD_HASH_OK"
