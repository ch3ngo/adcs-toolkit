$ErrorActionPreference='Continue'
$out='C:\lab\export\r2\14-acl-dump.txt'
$L=New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $L.Add($s); Write-Host $s }
$cfg = (Get-ADRootDSE).configurationNamingContext
$schema = (Get-ADRootDSE).schemaNamingContext
$names = @{}
Get-ADObject -SearchBase $schema -LDAPFilter '(schemaIDGUID=*)' -Properties lDAPDisplayName,schemaIDGUID |
  ForEach-Object { $names[[guid][byte[]]$_.schemaIDGUID] = $_.lDAPDisplayName }
foreach ($dn in @(
  "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$cfg",
  "CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg",
  "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg",
  "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg",
  "CN=CA01,CN=Computers,DC=lab,DC=local")) {
  Say "== $dn"
  (Get-Acl "AD:$dn").Access | Where-Object { $_.AccessControlType -eq 'Allow' } |
    Select-Object IdentityReference, ActiveDirectoryRights,
      @{n='ObjectType';e={ if ($_.ObjectType -eq [guid]::Empty) {'<all>'}
                           elseif ($names[$_.ObjectType]) { $names[$_.ObjectType] }
                           else { "UNRESOLVED $($_.ObjectType)" } }} |
    Format-Table -AutoSize -Wrap | Out-String -Width 240 | ForEach-Object { Say $_.TrimEnd() }
}
Say "RESULT: R2_ACL_DUMP_OK"
$L -join "`r`n" | Set-Content $out -Encoding UTF8
