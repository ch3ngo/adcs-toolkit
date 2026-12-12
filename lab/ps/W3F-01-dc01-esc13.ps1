<#
W3F-01-dc01-esc13.ps1
Wave 3 block 6, ESC13. Verifies the baseline, then:
  - creates ESC13-TransitiveParent (universal security) and nests ESC13-Admins
    inside it, to see whether the PAC carries the transitive parent SID;
  - creates ESC13-Populated with alice as a member and tries to link a fresh
    OID object to it (does AD reject linking a populated group?);
  - tries Add-ADGroupMember on the already-linked ESC13-Admins;
  - grants ESC13-Admins DCSync on the domain so the linked group has a right
    that can be exercised end to end;
  - revert removes every change.
#>
param([ValidateSet('verify','setup','linktest','linkexisting','revert')][string]$Action = 'verify')

$ErrorActionPreference = 'Continue'
Import-Module ActiveDirectory

$config = (Get-ADRootDSE).ConfigurationNamingContext
$oidBase = "CN=OID,CN=Public Key Services,CN=Services,$config"
$tplBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$config"
$groupPath = "OU=Groups,DC=lab,DC=local"
$linkedGroupDn = "CN=ESC13-Admins,$groupPath"
$parentGroupDn = "CN=ESC13-TransitiveParent,$groupPath"
$populatedDn = "CN=ESC13-Populated,$groupPath"
$newOid = "1.3.6.1.4.1.311.21.8.1934178.7574290.2703770.4099705.8100017.194.1.120"

function Show-State {
    Write-Host "=== ESC13 baseline state ==="
    $tpl = Get-ADObject "CN=ESC13-IssuancePolicy,$tplBase" -Properties msPKI-Certificate-Policy,msPKI-RA-Policies,msPKI-Enrollment-Flag,pKIExtendedKeyUsage,msPKI-Template-Schema-Version
    Write-Host ("template policy : {0}" -f ($tpl.'msPKI-Certificate-Policy' -join ','))
    Write-Host ("template RA     : {0}" -f ($tpl.'msPKI-RA-Policies' -join ','))
    Write-Host ("enrollment flag : {0}" -f $tpl.'msPKI-Enrollment-Flag')
    Write-Host ("schema          : {0}" -f $tpl.'msPKI-Template-Schema-Version')
    Write-Host ("EKU             : {0}" -f ($tpl.pKIExtendedKeyUsage -join ','))

    Get-ADObject -Filter 'msDS-OIDToGroupLink -like "*"' -SearchBase $oidBase -Properties msDS-OIDToGroupLink,DisplayName,msPKI-Cert-Template-OID |
        ForEach-Object {
            Write-Host ("OID object      : {0}" -f $_.DistinguishedName)
            Write-Host ("  oid           : {0}" -f $_.'msPKI-Cert-Template-OID')
            Write-Host ("  displayName   : {0}" -f $_.DisplayName)
            Write-Host ("  link          : {0}" -f $_.'msDS-OIDToGroupLink')
        }

    foreach ($dn in @($linkedGroupDn, $parentGroupDn, $populatedDn)) {
        try {
            $g = Get-ADGroup $dn -Properties Members,MemberOf,GroupScope,GroupCategory
            Write-Host ("group {0}: scope={1} cat={2} members={3} memberOf={4}" -f $g.Name, $g.GroupScope, $g.GroupCategory,
                (@($g.Members).Count), (@($g.MemberOf).Count))
            foreach ($m in @($g.Members)) { Write-Host ("  member: {0}" -f $m) }
            foreach ($m in @($g.MemberOf)) { Write-Host ("  memberOf: {0}" -f $m) }
            $sid = $g.SID.Value
            Write-Host ("  sid: {0}  rid: {1}" -f $sid, ($sid.Split('-')[-1]))
        } catch { Write-Host ("group {0}: MISSING" -f $dn) }
    }

    Write-Host "=== domain DCSync ACEs ==="
    $acl = Get-Acl "AD:DC=lab,DC=local"
    $acl.Access | Where-Object { $_.IdentityReference -like '*ESC13*' } |
        ForEach-Object { Write-Host ("  {0} {1} {2} {3}" -f $_.IdentityReference, $_.ActiveDirectoryRights, $_.ObjectType, $_.AccessControlType) }

    $ca = Get-ADObject "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$config" -Properties certificateTemplates
    $published = @($ca.certificateTemplates)
    Write-Host ("CA object templates count: {0}" -f $published.Count)
    Write-Host ("CA object contains ESC13 : {0}" -f ($published -match '^ESC13-IssuancePolicy$').Count)
    Write-Host ("CA object first entries   : {0}" -f (($published | Select-Object -First 6) -join ', '))
    Write-Host 'RESULT: W3F01_VERIFY_OK'
}

function LinkTest {
    $newOidDn = "CN=$newOid,$oidBase"
    if (-not (Get-ADObject -Filter "distinguishedName -eq '$newOidDn'" -ErrorAction SilentlyContinue)) {
        try {
            New-ADObject -Name $newOid -Type msPKI-Enterprise-Oid -Path $oidBase `
                -OtherAttributes @{'msPKI-Cert-Template-OID' = $newOid; 'displayName' = 'W3F ESC13 populated test'} -ErrorAction Stop | Out-Null
            Write-Host "created OID object $newOidDn"
        } catch {
            Write-Host ("OID object creation failed: {0}" -f $_.Exception.Message)
        }
    }
    try {
        Set-ADObject -Identity $newOidDn -Replace @{'msDS-OIDToGroupLink' = $populatedDn} -ErrorAction Stop
        Write-Host "LINK TO POPULATED GROUP: ACCEPTED (unexpected)"
        Get-ADObject $newOidDn -Properties msDS-OIDToGroupLink | ForEach-Object { Write-Host ("  link now: {0}" -f $_.'msDS-OIDToGroupLink') }
        Set-ADObject -Identity $newOidDn -Clear msDS-OIDToGroupLink
    } catch {
        Write-Host "LINK TO POPULATED GROUP: REJECTED"
        Write-Host ("  error: {0}" -f $_.Exception.Message)
        if ($_.Exception.InnerException) { Write-Host ("  inner: {0}" -f $_.Exception.InnerException.Message) }
    }
    Write-Host 'RESULT: W3F01_LINKTEST_OK'
}

function LinkExisting {
    $linkedOidDn = "CN=106.3B5680B782D74F918AF0D3E1A8C6B620,CN=OID,CN=Public Key Services,CN=Services,$config"
    Write-Host ("subject: {0}" -f $linkedOidDn)
    Write-Host ("current link: {0}" -f (Get-ADObject $linkedOidDn -Properties msDS-OIDToGroupLink).'msDS-OIDToGroupLink')
    try {
        Set-ADObject -Identity $linkedOidDn -Replace @{'msDS-OIDToGroupLink' = $populatedDn} -ErrorAction Stop
        Write-Host "LINK EXISTING OID TO POPULATED GROUP: ACCEPTED (unexpected)"
        Write-Host ("  link now: {0}" -f (Get-ADObject $linkedOidDn -Properties msDS-OIDToGroupLink).'msDS-OIDToGroupLink')
    } catch {
        Write-Host "LINK EXISTING OID TO POPULATED GROUP: REJECTED"
        Write-Host ("  error: {0}" -f $_.Exception.Message)
        if ($_.Exception.InnerException) { Write-Host ("  inner: {0}" -f $_.Exception.InnerException.Message) }
    } finally {
        try {
            Set-ADObject -Identity $linkedOidDn -Replace @{'msDS-OIDToGroupLink' = $linkedGroupDn} -ErrorAction Stop
            Write-Host ("restored link: {0}" -f (Get-ADObject $linkedOidDn -Properties msDS-OIDToGroupLink).'msDS-OIDToGroupLink')
        } catch { Write-Host ("RESTORE FAILED: {0}" -f $_.Exception.Message) }
    }
    Write-Host 'RESULT: W3F01_LINKEXISTING_OK'
}

function Setup {
    # Transitive parent: ESC13-Admins is nested inside it. The link group must
    # stay empty, but the parent is a separate group and can hold it.
    if (-not (Get-ADGroup -Filter "Name -eq 'ESC13-TransitiveParent'" -ErrorAction SilentlyContinue)) {
        New-ADGroup -Name 'ESC13-TransitiveParent' -GroupScope Universal -GroupCategory Security -Path $groupPath -Description 'W3F ESC13 transitive parent' | Out-Null
        Write-Host "created ESC13-TransitiveParent"
    }
    try {
        Add-ADGroupMember -Identity $parentGroupDn -Members $linkedGroupDn -ErrorAction Stop
        Write-Host "nested ESC13-Admins inside ESC13-TransitiveParent: OK"
    } catch {
        Write-Host ("nested add failed: {0}" -f $_.Exception.Message)
    }

    # Populated group, then try to link an OID object to it.
    if (-not (Get-ADGroup -Filter "Name -eq 'ESC13-Populated'" -ErrorAction SilentlyContinue)) {
        New-ADGroup -Name 'ESC13-Populated' -GroupScope Universal -GroupCategory Security -Path $groupPath -Description 'W3F ESC13 populated link test' | Out-Null
        Add-ADGroupMember -Identity $populatedDn -Members 'alice'
        Write-Host "created ESC13-Populated with alice"
    }

    $newOidDn = "CN=$newOid,$oidBase"
    if (-not (Get-ADObject -Filter "distinguishedName -eq '$newOidDn'" -ErrorAction SilentlyContinue)) {
        try {
            New-ADObject -Name $newOid -Type msPKI-Enterprise-Oid -Path $oidBase `
                -OtherAttributes @{'msPKI-Cert-Template-OID' = $newOid; 'msPKI-Cert-Template-OID-Name' = 'W3F ESC13 populated test'} -ErrorAction Stop | Out-Null
            Write-Host "created OID object $newOidDn"
        } catch {
            Write-Host ("OID object creation failed: {0}" -f $_.Exception.Message)
        }
    }
    try {
        Set-ADObject -Identity $newOidDn -Replace @{'msDS-OIDToGroupLink' = $populatedDn} -ErrorAction Stop
        Write-Host "LINK TO POPULATED GROUP: ACCEPTED (unexpected)"
        Get-ADObject $newOidDn -Properties msDS-OIDToGroupLink | ForEach-Object { Write-Host ("  link now: {0}" -f $_.'msDS-OIDToGroupLink') }
        Set-ADObject -Identity $newOidDn -Clear msDS-OIDToGroupLink
    } catch {
        Write-Host "LINK TO POPULATED GROUP: REJECTED"
        Write-Host ("  error: {0}" -f $_.Exception.Message)
        if ($_.Exception.InnerException) { Write-Host ("  inner: {0}" -f $_.Exception.InnerException.Message) }
    }

    # Direct member add on the already-linked, empty group.
    try {
        Add-ADGroupMember -Identity $linkedGroupDn -Members 'alice' -ErrorAction Stop
        Write-Host "ADD MEMBER TO LINKED GROUP: ACCEPTED (unexpected)"
        Remove-ADGroupMember -Identity $linkedGroupDn -Members 'alice' -Confirm:$false
    } catch {
        Write-Host "ADD MEMBER TO LINKED GROUP: REJECTED"
        Write-Host ("  error: {0}" -f $_.Exception.Message)
        if ($_.Exception.InnerException) { Write-Host ("  inner: {0}" -f $_.Exception.InnerException.Message) }
    }

    # Grant DCSync (replication extended rights) to the linked group.
    $group = Get-ADGroup $linkedGroupDn
    $acl = Get-Acl "AD:DC=lab,DC=local"
    $rights = [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $guids = @(
        [guid]'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2',   # Replicating Directory Changes
        [guid]'1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'    # Replicating Directory Changes All
    )
    foreach ($g in $guids) {
        $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($group.SID, $rights, $allow, $g)
        $acl.AddAccessRule($rule)
    }
    Set-Acl -Path "AD:DC=lab,DC=local" -AclObject $acl
    Write-Host "granted DCSync extended rights to ESC13-Admins"
    Write-Host 'RESULT: W3F01_SETUP_OK'
}

function Revert {
    try { Remove-ADGroup -Identity $populatedDn -Confirm:$false; Write-Host "removed ESC13-Populated" } catch { Write-Host "ESC13-Populated: $($_.Exception.Message)" }
    try { Remove-ADGroup -Identity $parentGroupDn -Confirm:$false; Write-Host "removed ESC13-TransitiveParent" } catch { Write-Host "ESC13-TransitiveParent: $($_.Exception.Message)" }
    $newOidDn = "CN=$newOid,$oidBase"
    try { Remove-ADObject -Identity $newOidDn -Recursive -Confirm:$false; Write-Host "removed test OID object" } catch { Write-Host "test OID: $($_.Exception.Message)" }
    $group = Get-ADGroup $linkedGroupDn
    $acl = Get-Acl "AD:DC=lab,DC=local"
    foreach ($ace in @($acl.Access | Where-Object { $_.IdentityReference -like '*ESC13-Admins*' })) {
        $acl.RemoveAccessRuleSpecific($ace) | Out-Null
    }
    Set-Acl -Path "AD:DC=lab,DC=local" -AclObject $acl
    Write-Host "removed ESC13-Admins DCSync ACEs"
    Write-Host 'RESULT: W3F01_REVERT_OK'
}

switch ($Action) {
    'verify' { Show-State }
    'setup'  { Setup; Show-State }
    'linktest' { LinkTest }
    'linkexisting' { LinkExisting }
    'revert' { Revert }
}
