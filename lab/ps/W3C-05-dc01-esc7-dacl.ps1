param(
    [string]$Action = 'snapshot',
    [string]$Tag = 'before',
    [string]$WorkDir = 'C:\lab\w3c\esc7'
)
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$cfg = (Get-ADRootDSE).configurationNamingContext
$dn = "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"
$acl = Get-Acl -Path "AD:\$dn"
$sd = ([ADSI]"LDAP://$dn").psbase.ObjectSecurity
$bin = $sd.GetSecurityDescriptorBinaryForm()
$h = [System.Security.Cryptography.SHA256]::Create().ComputeHash($bin)
$sha = (($h | ForEach-Object { $_.ToString('x2') }) -join '')

switch ($Action) {
    'snapshot' {
        $acl.Sddl | Set-Content -Path "$WorkDir\dacl-$Tag.sddl" -Encoding UTF8
        @(
            "tag      : $Tag",
            "time     : $((Get-Date).ToString('s'))",
            "dn       : $dn",
            "sd length: $($bin.Length)",
            "sd sha256: $sha",
            "sddl     : $($acl.Sddl)"
        ) | Set-Content -Path "$WorkDir\dacl-$Tag.txt" -Encoding UTF8
        Get-Content "$WorkDir\dacl-$Tag.txt"
    }
    'restore' {
        $saved = Get-Content -Path "$WorkDir\dacl-$Tag.sddl" -Raw
        $new = New-Object System.DirectoryServices.ActiveDirectorySecurity
        $new.SetSecurityDescriptorSddlForm($saved.Trim(), [System.Security.AccessControl.AccessControlSections]::All)
        Set-Acl -Path "AD:\$dn" -AclObject $new
        Start-Sleep -Seconds 2
        $acl2 = Get-Acl -Path "AD:\$dn"
        $sd2 = ([ADSI]"LDAP://$dn").psbase.ObjectSecurity
        $bin2 = $sd2.GetSecurityDescriptorBinaryForm()
        $h2 = [System.Security.Cryptography.SHA256]::Create().ComputeHash($bin2)
        "restored_from : $Tag"
        "sd sha256 now : $((($h2 | ForEach-Object { $_.ToString('x2') }) -join ''))"
        "sddl matches  : $($acl2.Sddl -eq $saved.Trim())"
    }
}
'RESULT: ESC7_DACL_DONE'
