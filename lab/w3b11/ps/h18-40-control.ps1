$ErrorActionPreference='Continue'
Write-Host "=== h18-40-control on $env:COMPUTERNAME ==="
$dn = (Get-ADDomain).DistinguishedName
$g = Get-ADGroup -Identity 'H18-Test' -ErrorAction SilentlyContinue
if (-not $g) { $g = New-ADGroup -Name 'H18-Test' -GroupScope Global -GroupCategory Security -Path 'OU=Groups,DC=lab,DC=local' -PassThru }
Add-ADGroupMember -Identity 'H18-Test' -Members 'bob' -ErrorAction SilentlyContinue
$acl = Get-Acl "AD:$dn"
$gid1 = [guid]'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
$gid2 = [guid]'1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
$has = $acl.Access | Where-Object { $_.IdentityReference -eq 'LAB\H18-Test' }
if (-not $has) {
  foreach ($gid in @($gid1,$gid2)) {
    $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
      $g.SID,[System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
      [System.Security.AccessControl.AccessControlType]::Allow,$gid)
    $acl.AddAccessRule($rule)
  }
  Set-Acl -Path "AD:$dn" -AclObject $acl
}
(Get-Acl "AD:$dn").Access | Where-Object { $_.IdentityReference -match 'H18-Test' } | ForEach-Object { "{0} {1} {2}" -f $_.IdentityReference,$_.ActiveDirectoryRights,$_.ObjectType }
Get-ADGroupMember 'H18-Test' | Select-Object -ExpandProperty SamAccountName
Write-Host 'RESULT: H18_CONTROL_OK'
