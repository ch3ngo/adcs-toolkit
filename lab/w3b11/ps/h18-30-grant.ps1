$ErrorActionPreference='Stop'
Write-Host "=== h18-30-grant on $env:COMPUTERNAME ==="
$dn = (Get-ADDomain).DistinguishedName
$g = Get-ADGroup -Identity 'ESC13-Admins'
$acl = Get-Acl "AD:$dn"
$guidGetChanges = [guid]'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
$guidGetChangesAll = [guid]'1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
$already = $acl.Access | Where-Object { $_.IdentityReference -eq $g.SID.Translate([System.Security.Principal.NTAccount]) -and $_.ObjectType -in @($guidGetChanges,$guidGetChangesAll) }
if (-not $already) {
  foreach ($gid in @($guidGetChanges,$guidGetChangesAll)) {
    $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
      $g.SID,
      [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
      [System.Security.AccessControl.AccessControlType]::Allow,
      $gid)
    $acl.AddAccessRule($rule)
  }
  Set-Acl -Path "AD:$dn" -AclObject $acl
  Write-Host 'DCSync ACEs added to ESC13-Admins'
} else { Write-Host 'DCSync ACEs already present' }
(Get-Acl "AD:$dn").Access | Where-Object { $_.IdentityReference -match 'ESC13' } | ForEach-Object { "{0} {1} objtype={2}" -f $_.IdentityReference,$_.ActiveDirectoryRights,$_.ObjectType }
Write-Host 'RESULT: H18_GRANT_OK'
