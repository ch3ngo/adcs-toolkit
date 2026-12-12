#Requires -Version 5.1
<#
    Enable-KeyArchivalLab.ps1: prepares lab.local CA01 for the T8 key archival
    test and can roll every change back.

    What it does, in order:
      1. Reports the CA's current KRA state (certutil -CAInfo kracount / kra /
         kraused / xchg).
      2. Issues a Key Recovery Agent certificate to Administrator and (optionally)
         exports it to a PFX.
      3. Registers that certificate with the CA. The documented path is the
         Recovery Agents page in certsrv.msc; -AttemptRegistryKra also tries the
         legacy KRACertCount / KRACertHash registry values, which is UNVERIFIED
         on current Windows. Either way the result is checked with -CAInfo kracount.
      4. Creates a copy of the User template with
         msPKI-Private-Key-Flag CT_FLAG_REQUIRE_PRIVATE_KEY_ARCHIVAL (0x1) set,
         and publishes it on the CA.
      5. Writes C:\lab\kra\lab-state.json so -Rollback can undo exactly what
         this run did.

    Nothing runs without -Execute. Snapshot CA01 first.

    Usage:
        .\Enable-KeyArchivalLab.ps1                       # report only
        .\Enable-KeyArchivalLab.ps1 -Execute -KraPfxPassword (Read-Host -AsSecureString)
        .\Enable-KeyArchivalLab.ps1 -Rollback -Execute
#>
[CmdletBinding(DefaultParameterSetName = 'Verify')]
param(
    [string]$CaConfig = 'CA01\LAB-CA01-CA',
    [string]$ForestDn = 'DC=lab,DC=local',

    [string]$KraTemplateName = 'KeyRecoveryAgent',
    [string]$KraSubjectMatch = 'CN=Administrator',
    [string]$ArchivalTemplateName = 'ESC-UserArchival',
    [string]$SourceTemplateName = 'User',

    [string]$OutDir = 'C:\lab\kra',
    [securestring]$KraPfxPassword,

    [Parameter(ParameterSetName = 'Execute')]
    [switch]$Execute,

    [Parameter(ParameterSetName = 'Rollback')]
    [switch]$Rollback,

    [switch]$AttemptRegistryKra,
    [switch]$RestartCa,
    [switch]$SkipTemplateCopy,
    [string]$TemplateOid,
    [string]$EnrollPrincipal = 'LAB\alice'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:StatePath = Join-Path $OutDir 'lab-state.json'

function Write-Step {
    param([string]$Message)
    Write-Host ''
    Write-Host ('== {0}' -f $Message) -ForegroundColor Cyan
}

function Write-Note {
    param([string]$Message)
    Write-Host ('   {0}' -f $Message) -ForegroundColor DarkGray
}

function Invoke-Tool {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$Arguments = @()
    )
    $quoted = foreach ($a in $Arguments) { if ($a -match '\s') { '"' + $a + '"' } else { $a } }
    Write-Note ("{0} {1}" -f $FilePath, ($quoted -join ' '))
    $output = & $FilePath @Arguments 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    foreach ($line in $output) { Write-Note ("  {0}" -f $line) }
    return [pscustomobject]@{ ExitCode = $code; Output = ($output -join [Environment]::NewLine); Lines = @($output) }
}

function Get-CaKraState {
    $state = [ordered]@{ Count = $null; Used = $null; KraCert = $null; ExchangeCert = $null; Raw = @{} }
    foreach ($info in @('kracount', 'kraused', 'kra', 'xchg')) {
        $res = Invoke-Tool -FilePath 'certutil' -Arguments @('-config', $CaConfig, '-CAInfo', $info)
        $state.Raw[$info] = $res.Output
        if ($res.ExitCode -ne 0) { continue }
        switch ($info) {
            'kracount' { if ($res.Output -match '(\d+)') { $state.Count = [int]$Matches[1] } }
            'kraused'  { if ($res.Output -match '(\d+)') { $state.Used = [int]$Matches[1] } }
            'kra'      { $state.KraCert = ($res.Lines | Where-Object { $_ -match 'Subject|NotAfter|Not Before' }) -join ' | ' }
            'xchg'     { $state.ExchangeCert = ($res.Lines | Where-Object { $_ -match 'Subject' }) -join ' | ' }
        }
    }
    return [pscustomobject]$state
}

function Save-LabState {
    param([System.Collections.IDictionary]$State)
    if (-not (Test-Path -LiteralPath $OutDir)) { [void](New-Item -ItemType Directory -Path $OutDir -Force) }
    $State | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $script:StatePath -Encoding UTF8
}

function Get-StateValue {
    param($State, [string]$Name, $Default = $null)
    if ($null -eq $State) { return $Default }
    $prop = $State.PSObject.Properties[$Name]
    if ($null -eq $prop -or $null -eq $prop.Value) { return $Default }
    return $prop.Value
}

function Read-LabState {
    if (-not (Test-Path -LiteralPath $script:StatePath)) { return $null }
    return Get-Content -LiteralPath $script:StatePath -Raw | ConvertFrom-Json
}

function Find-KraCertificate {
    param([string]$SubjectMatch)

    $ekuOid = '1.3.6.1.4.1.311.21.6'
    $candidates = Get-ChildItem Cert:\CurrentUser\My | Where-Object {
        $_.HasPrivateKey -and ($_.Subject -match [regex]::Escape($SubjectMatch))
    } | Where-Object {
        $eku = $_.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | Select-Object -First 1
        if ($null -eq $eku) { return $false }
        return ($eku.Format($false) -match [regex]::Escape($ekuOid))
    } | Sort-Object NotAfter -Descending

    return ($candidates | Select-Object -First 1)
}

function New-KraCertificate {
    param([string]$Template, [string]$SubjectMatch)

    $existing = Find-KraCertificate -SubjectMatch $SubjectMatch
    if ($existing) {
        Write-Note ("Existing KRA certificate found: {0} ({1})" -f $existing.Thumbprint, $existing.NotAfter)
        return $existing
    }

    Write-Note ("Requesting template '{0}' for {1}." -f $Template, $SubjectMatch)

    # certreq is used instead of Get-Certificate because the KeyRecoveryAgent
    # template carries CT_FLAG_PEND_ALL_REQUESTS (msPKI-Enrollment-Flag 0x2 on
    # this build), so every request pends. certreq prints the RequestId that
    # -resubmit and -retrieve need; Get-Certificate's result object on this
    # build does not expose RequestId at all, which made the old path fail with
    # "The property 'RequestId' cannot be found on this object".
    $work = Join-Path $OutDir 'kra-request'
    if (-not (Test-Path -LiteralPath $work)) { [void](New-Item -ItemType Directory -Path $work -Force) }
    $inf = @"
[Version]
Signature="`$Windows NT`$"

[NewRequest]
Subject = "$SubjectMatch"
KeySpec = 1
KeyLength = 2048
Exportable = TRUE
MachineKeySet = FALSE
PrivateKeyArchive = FALSE
UserProtected = FALSE
ProviderName = "Microsoft RSA SChannel Cryptographic Provider"
ProviderType = 12
RequestType = PKCS10

[RequestAttributes]
CertificateTemplate = $Template
"@
    Set-Content -LiteralPath "$work\kra.inf" -Value $inf -Encoding ASCII

    $new = Invoke-Tool -FilePath 'certreq' -Arguments @('-new', '-f', "$work\kra.inf", "$work\kra.req")
    if ($new.ExitCode -ne 0) { throw "certreq -new failed ($($new.ExitCode))" }

    $submit = Invoke-Tool -FilePath 'certreq' -Arguments @('-submit', '-f', '-config', $CaConfig, "$work\kra.req", "$work\kra.cer")
    if ($submit.ExitCode -ne 0) { throw "certreq -submit failed ($($submit.ExitCode)): $($submit.Output)" }

    $requestId = $null
    $m = [regex]::Match($submit.Output, 'RequestId:\s*"?(\d+)"?')
    if ($m.Success) { $requestId = $m.Groups[1].Value }

    $pending = ($submit.Output -match 'pending') -or -not (Test-Path -LiteralPath "$work\kra.cer")
    if ($pending) {
        if (-not $requestId) { throw 'The request is pending and no RequestId could be parsed from the certreq output.' }
        Write-Note ("  request {0} is pending; issuing it as certificate manager" -f $requestId)
        $resubmit = Invoke-Tool -FilePath 'certutil' -Arguments @('-config', $CaConfig, '-resubmit', $requestId)
        if ($resubmit.ExitCode -ne 0) { throw "certutil -resubmit $requestId failed ($($resubmit.ExitCode))" }
        Start-Sleep -Seconds 3
        $retrieve = Invoke-Tool -FilePath 'certreq' -Arguments @('-retrieve', '-f', '-config', $CaConfig, $requestId, "$work\kra.cer")
        if ($retrieve.ExitCode -ne 0) { throw "certreq -retrieve $requestId failed ($($retrieve.ExitCode))" }
    }

    if (Test-Path -LiteralPath "$work\kra.cer") {
        $null = Invoke-Tool -FilePath 'certreq' -Arguments @('-accept', "$work\kra.cer")
    }

    $cert = Find-KraCertificate -SubjectMatch $SubjectMatch
    if ($null -eq $cert) {
        throw "KRA certificate was not found in Cert:\CurrentUser\My after enrollment. Check approval state with: certutil -config $CaConfig -view -restrict ""RequestID=$requestId"""
    }
    return $cert
}

function Export-KraCertificate {
    param($Certificate, [securestring]$Password, [string]$Path)

    if (-not $Password) {
        Write-Note 'No -KraPfxPassword supplied, skipping the PFX export (krarecover also accepts -KraThumbprint).'
        return $null
    }
    Export-PfxCertificate -Cert $Certificate -FilePath $Path -Password $Password | Out-Null
    Write-Note ("Exported KRA PFX: {0}" -f $Path)
    return $Path
}

function Add-KraToCa {
    param([string]$Thumbprint, [switch]$AttemptRegistry, [switch]$RestartService)

    $state = Get-CaKraState
    if ($state.Count -ge 1) {
        Write-Note ("CA already reports {0} KRA certificate(s)." -f $state.Count)
        return $true
    }

    if ($AttemptRegistry) {
        Write-Note 'Registry attempt: CA\KRACertCount=1 and CA\KRACertHash += <thumbprint>.'
        Write-Note 'This mirrors the Windows Server 2003-era values; UNVERIFIED on current Windows.'
        $null = Invoke-Tool -FilePath 'certutil' -Arguments @('-setreg', 'CA\KRACertCount', '1')
        $null = Invoke-Tool -FilePath 'certutil' -Arguments @('-setreg', 'CA\KRACertHash', "+$Thumbprint")

        if ($RestartService) {
            try {
                Restart-Service -Name CertSvc -Force -ErrorAction Stop
                Start-Sleep -Seconds 2
            }
            catch {
                Write-Note ("Could not restart CertSvc: {0}" -f $_.Exception.Message)
            }
        }

        $after = Get-CaKraState
        if ($after.Count -ge 1) {
            Write-Note ("CA reports {0} KRA certificate(s) after the registry change." -f $after.Count)
            return $true
        }
        Write-Note 'The registry change did not take effect.'
    }

    Write-Host ''
    Write-Host 'Manual step required (documented path, MS-CSRA 3.1.4.2.3 / CR_PROP_KRACERT):' -ForegroundColor Yellow
    Write-Host '  1. certsrv.msc on CA01, right-click the CA, Properties.'
    Write-Host '  2. Recovery Agents tab, Add, select the Administrator KRA certificate.'
    Write-Host '  3. Apply. Confirm with: certutil -config CA01\LAB-CA01-CA -CAInfo kracount'
    Write-Host ''
    return $false
}

function Get-TemplateObject {
    param([string]$Name, [string]$ConfigurationDn)

    $path = "LDAP://CN=$Name,CN=Certificate Templates,CN=Public Key Services,CN=Services,$ConfigurationDn"
    try {
        $entry = New-Object System.DirectoryServices.DirectoryEntry($path)
        if ($entry.Properties['cn'].Value) { return $entry }
    }
    catch { }
    return $null
}

function Get-NextTemplateOid {
    param([string]$ConfigurationDn)

    $path = "LDAP://CN=Certificate Templates,CN=Public Key Services,CN=Services,$ConfigurationDn"
    $entry = New-Object System.DirectoryServices.DirectoryEntry($path)
    $oids = @()
    foreach ($child in $entry.Children) {
        $value = "$($child.Properties['msPKI-Cert-Template-OID'].Value)"
        if ($value -match '^\d+(\.\d+)+$') { $oids += $value }
    }
    if ($oids.Count -eq 0) { throw 'No template OIDs found under CN=Certificate Templates.' }

    $numeric = $oids | ForEach-Object {
        $parts = $_ -split '\.'
        [pscustomobject]@{ Oid = $_; Parts = $parts; Last = [int]$parts[-1]; Prefix = ($parts[0..($parts.Count - 2)] -join '.') }
    }
    $group = $numeric | Group-Object Prefix | Sort-Object Count -Descending | Select-Object -First 1
    $next = ($group.Group | Measure-Object -Property Last -Maximum).Maximum + 1
    return ('{0}.{1}' -f $group.Name, $next)
}

function Register-TemplateOid {
    param([string]$Oid, [string]$DisplayName, [string]$ConfigurationDn)
    # The CA only loads a template whose OID is registered as an
    # msPKI-Enterprise-Oid object under CN=OID. The RDN has a 64 character
    # limit, so the object is CN=<last OID arc>.<32 hex chars>, never the OID
    # itself (same rule as lab/ps/2A-01-dc-templates.ps1).
    $oidBase = "CN=OID,CN=Public Key Services,CN=Services,$ConfigurationDn"
    $path = "LDAP://$oidBase"
    $container = New-Object System.DirectoryServices.DirectoryEntry($path)
    foreach ($child in $container.Children) {
        if ("$($child.Properties['msPKI-Cert-Template-OID'].Value)" -eq $Oid) {
            Write-Note ("  OID object already present: {0}" -f $child.Properties['distinguishedName'].Value)
            return
        }
    }
    $last = $Oid.Split('.')[-1]
    $suffix = [guid]::NewGuid().ToString('N').ToUpper()
    $obj = $container.Children.Add("CN=$last.$suffix", 'msPKI-Enterprise-Oid')
    $obj.Properties['displayName'].Value = $DisplayName
    $obj.Properties['msPKI-Cert-Template-OID'].Value = $Oid
    $obj.Properties['flags'].Value = 1
    $obj.CommitChanges()
    Write-Note ("  OID object created: CN=$last.$suffix")
}

function Grant-EnrollRight {
    param([string]$TemplateName, [string]$ConfigurationDn, [string]$Principal)
    if (-not $Principal) { return }
    $dn = "CN=$TemplateName,CN=Certificate Templates,CN=Public Key Services,CN=Services,$ConfigurationDn"
    $entry = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    $sid = (New-Object System.Security.Principal.NTAccount($Principal)).Translate([System.Security.Principal.SecurityIdentifier])
    $rightEnroll = [GUID]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
    $acl = $entry.ObjectSecurity
    foreach ($ace in $acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])) {
        if ($ace.IdentityReference -eq $sid -and $ace.AccessControlType -eq 'Allow' -and
            ($ace -is [System.DirectoryServices.ActiveDirectoryAccessRule]) -and $ace.ObjectType -eq $rightEnroll) {
            Write-Note ("  Enroll ACE for {0} already present" -f $Principal)
            return
        }
    }
    $en = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        $sid, [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
        [System.Security.AccessControl.AccessControlType]::Allow, $rightEnroll)
    $acl.AddAccessRule($en)
    $entry.ObjectSecurity = $acl
    $entry.CommitChanges()
    Write-Note ("  granted Enroll to {0}" -f $Principal)
}

function Set-ArchivalTemplateShape {
    <#
        Key archival needs a version 2 (or later) template. The built-in User
        template is version 1, so a straight copy produces a template whose
        client side always builds a PKCS#10, and the CA then rejects every
        request with 0x80094804 CERTSRV_E_ARCHIVED_KEY_REQUIRED ("The request is
        missing a required private key for archival by the server"). Observed
        first run on 01/12/2026: alice's request 13 was denied for exactly that
        reason while msPKI-Private-Key-Flag was already 0x11.

        This runs on both the create path and the "template already exists"
        path, so a half-configured template left by an earlier run is repaired
        instead of being skipped.
    #>
    param($Entry, [string]$Name)

    $changed = $false

    $schema = 0
    if ($Entry.Properties.Contains('msPKI-Template-Schema-Version')) {
        $schema = [int]$Entry.Properties['msPKI-Template-Schema-Version'].Value
    }
    if ($schema -lt 2) {
        $Entry.Properties['msPKI-Template-Schema-Version'].Value = 2
        Write-Note ("  schema version {0} -> 2 (archival requires v2 or later)" -f $schema)
        $changed = $true
    }

    $revision = 0
    if ($Entry.Properties.Contains('revision')) { $revision = [int]$Entry.Properties['revision'].Value }
    if ($revision -lt 100) {
        $Entry.Properties['revision'].Value = 100
        Write-Note ("  revision {0} -> 100" -f $revision)
        $changed = $true
    }

    $privateKeyFlag = 0
    if ($Entry.Properties.Contains('msPKI-Private-Key-Flag')) {
        $privateKeyFlag = [int]$Entry.Properties['msPKI-Private-Key-Flag'].Value
    }
    if (-not ($privateKeyFlag -band 0x1)) {
        $Entry.Properties['msPKI-Private-Key-Flag'].Value = ($privateKeyFlag -bor 0x1)
        Write-Note ("  msPKI-Private-Key-Flag: 0x{0:X} -> 0x{1:X}" -f $privateKeyFlag, ($privateKeyFlag -bor 0x1))
        $changed = $true
    }

    # The built-in User template's name flag (0xA6000000) asks the CA to build
    # the subject and an e-mail SAN from the directory object. Two observed
    # failures on this lab:
    #   request 14, flag 0xA6000000: 0x80094812 CERTSRV_E_SUBJECT_EMAIL_REQUIRED
    #     (alice has no mail attribute)
    #   request 15, flag 0x00200000: 0x80094001 CERTSRV_E_BAD_REQUESTSUBJECT,
    #     the CMC arrived with an empty subject
    # so the archival template asks the enrollee to supply the subject instead,
    # which is also how every other lab template is built. The caller passes
    # -SubjectName CN=<user>.
    $nameFlag = 0
    if ($Entry.Properties.Contains('msPKI-Certificate-Name-Flag')) {
        $nameFlag = [int]$Entry.Properties['msPKI-Certificate-Name-Flag'].Value
    }
    if ($nameFlag -ne 0x1) {
        $Entry.Properties['msPKI-Certificate-Name-Flag'].Value = 0x1
        Write-Note ("  msPKI-Certificate-Name-Flag: 0x{0:X} -> 0x1 (enrollee supplies subject)" -f $nameFlag)
        $changed = $true
    }

    if ($changed) { $Entry.CommitChanges() }
    else { Write-Note ("  template '{0}' already has the archival shape (schema {1}, revision {2})" -f $Name, $schema, $revision) }
}

function New-ArchivalTemplate {
    param(
        [string]$SourceName,
        [string]$NewName,
        [string]$ConfigurationDn,
        [string]$Oid,
        [string]$EnrollPrincipal
    )

    $source = Get-TemplateObject -Name $SourceName -ConfigurationDn $ConfigurationDn
    if ($null -eq $source) { throw "Source template '$SourceName' not found in AD." }

    $existing = Get-TemplateObject -Name $NewName -ConfigurationDn $ConfigurationDn
    if ($existing) {
        Write-Note ("Template '{0}' already exists, re-applying the archival shape." -f $NewName)
        $existingOid = "$($existing.Properties['msPKI-Cert-Template-OID'].Value)"
        if ($existingOid) { Register-TemplateOid -Oid $existingOid -DisplayName $NewName -ConfigurationDn $ConfigurationDn }
        Set-ArchivalTemplateShape -Entry $existing -Name $NewName
        Grant-EnrollRight -TemplateName $NewName -ConfigurationDn $ConfigurationDn -Principal $EnrollPrincipal
        return $true
    }

    if (-not $Oid) { $Oid = Get-NextTemplateOid -ConfigurationDn $ConfigurationDn }
    Write-Note ("New template '{0}' with OID {1} (copied from '{2}')." -f $NewName, $Oid, $SourceName)

    $skip = @(
        'distinguishedName', 'objectGUID', 'objectSid', 'whenCreated', 'whenChanged',
        'uSNCreated', 'uSNChanged', 'instanceType', 'nTSecurityDescriptor',
        'dSCorePropagationData', 'cn', 'name', 'msPKI-Cert-Template-OID', 'flags',
        'replPropertyMetaData', 'msDS-ObjectReference'
    )

    $container = New-Object System.DirectoryServices.DirectoryEntry("LDAP://CN=Certificate Templates,CN=Public Key Services,CN=Services,$ConfigurationDn")
    $template = $container.Children.Add("CN=$NewName", 'pKICertificateTemplate')
    $template.Properties['cn'].Value = $NewName
    $template.Properties['displayName'].Value = $NewName
    if ($template.Properties.Contains('name')) { $template.Properties['name'].Value = $NewName }

    foreach ($prop in $source.Properties.PropertyNames) {
        if ($prop -in $skip) { continue }
        $value = $source.Properties[$prop].Value
        if ($null -eq $value) { continue }
        try {
            $template.Properties[$prop].Value = $value
        }
        catch {
            Write-Note ("  skipped attribute {0}: {1}" -f $prop, $_.Exception.Message)
        }
    }

    # CT_FLAG_REQUIRE_PRIVATE_KEY_ARCHIVAL = 0x1 (MS-CRTD 2.25), plus the schema
    # bump to v2 that archival actually requires (see Set-ArchivalTemplateShape).
    $privateKeyFlag = 0
    if ($template.Properties.Contains('msPKI-Private-Key-Flag')) {
        $privateKeyFlag = [int]$template.Properties['msPKI-Private-Key-Flag'].Value
    }
    $template.Properties['msPKI-Private-Key-Flag'].Value = ($privateKeyFlag -bor 0x1)
    Write-Note ("  msPKI-Private-Key-Flag: 0x{0:X} -> 0x{1:X}" -f $privateKeyFlag, ($privateKeyFlag -bor 0x1))
    $template.Properties['msPKI-Template-Schema-Version'].Value = 2
    $template.Properties['revision'].Value = 100
    Write-Note '  schema version forced to 2, revision 100'

    $template.Properties['msPKI-Cert-Template-OID'].Value = $Oid
    $template.CommitChanges()
    Write-Note '  Template object created. If AD rejected the copy, duplicate it from the Certificate Templates MMC instead.'
    Register-TemplateOid -Oid $Oid -DisplayName $NewName -ConfigurationDn $ConfigurationDn
    Grant-EnrollRight -TemplateName $NewName -ConfigurationDn $ConfigurationDn -Principal $EnrollPrincipal
    return $true
}

function Publish-Template {
    param([string]$Name)
    $null = Invoke-Tool -FilePath 'certutil' -Arguments @('-config', $CaConfig, '-SetCATemplates', "+$Name")
    $list = Invoke-Tool -FilePath 'certutil' -Arguments @('-config', $CaConfig, '-catemplates')
    $published = $list.Output -match [regex]::Escape($Name)
    Write-Note ("Published: {0}" -f $published)
    return $published
}

function Get-ConfigurationDn {
    # Certificate templates live in the Configuration NC, not the domain NC.
    # Derived from RootDSE so the helper works from any domain-joined host.
    $root = New-Object System.DirectoryServices.DirectoryEntry('LDAP://RootDSE')
    return "$($root.Properties['configurationNamingContext'].Value)"
}

# ---------------------------------------------------------------- main

# The template functions want the Configuration naming context
# (CN=Configuration,DC=lab,DC=local). The parameter default is the domain DN, so
# normalize it here; passing the domain DN made every lookup miss with
# "Source template 'User' not found in AD".
if ($ForestDn -notmatch 'CN=Configuration') {
    $ForestDn = Get-ConfigurationDn
    Write-Host ("Configuration naming context: {0}" -f $ForestDn)
}

if ($Rollback -and $Execute) {
    $state = Read-LabState
    if ($null -eq $state) { throw "No state file at $script:StatePath; nothing to roll back." }

    Write-Step 'Rollback: unpublish template'
    $templateName = Get-StateValue -State $state -Name 'TemplateName'
    if ($templateName) {
        $null = Invoke-Tool -FilePath 'certutil' -Arguments @('-config', $CaConfig, '-SetCATemplates', "-$templateName")
    }

    Write-Step 'Rollback: delete template object'
    if ($templateName -and (Get-StateValue -State $state -Name 'TemplateCreated' -Default $false)) {
        $entry = Get-TemplateObject -Name $templateName -ConfigurationDn $ForestDn
        if ($entry) {
            $entry.DeleteTree()
            Write-Note ("Deleted CN=$templateName.")
        }
        else {
            Write-Note 'Template object already gone.'
        }
    }

    Write-Step 'Rollback: KRA registration'
    if (Get-StateValue -State $state -Name 'RegistryTouched' -Default $false) {
        $null = Invoke-Tool -FilePath 'certutil' -Arguments @('-setreg', 'CA\KRACertCount', '0')
        Write-Note 'KRACertCount reset to 0. KRACertHash is left in place; it is ignored while the count is 0.'
        if ($RestartCa) {
            try { Restart-Service -Name CertSvc -Force -ErrorAction Stop } catch { Write-Note $_.Exception.Message }
        }
    }

    Write-Step 'Rollback: KRA certificate'
    $kraThumbprint = Get-StateValue -State $state -Name 'KraThumbprint'
    if ($kraThumbprint) {
        $cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Thumbprint -eq $kraThumbprint }
        if ($cert) {
            Remove-Item -LiteralPath ("Cert:\CurrentUser\My\" + $cert.Thumbprint) -Force
            Write-Note ("Removed KRA certificate {0} from CurrentUser\My." -f $kraThumbprint)
        }
    }

    Write-Step 'Rollback: state'
    Save-LabState -State @{
        rolled_back_at = (Get-Date -Format 'dd/MM/yyyy HH:mm:ss')
        previous       = $state
    }
    Write-Host 'Rollback complete. Verify with: certutil -config CA01\LAB-CA01-CA -CAInfo kracount' -ForegroundColor Green
    return
}

Write-Step 'CA key archival state (before)'
$before = Get-CaKraState
Write-Note ("KRA count: {0}, used: {1}" -f $before.Count, $before.Used)
if ($before.KraCert) { Write-Note $before.KraCert }
if ($before.ExchangeCert) { Write-Note $before.ExchangeCert }

$templateExists = $null -ne (Get-TemplateObject -Name $ArchivalTemplateName -ConfigurationDn $ForestDn)
Write-Note ("Archival template '{0}' exists: {1}" -f $ArchivalTemplateName, $templateExists)

if (-not $Execute) {
    Write-Host ''
    Write-Host 'Report only. Re-run with -Execute to make changes (snapshot CA01 first).' -ForegroundColor Yellow
    return
}

if ($env:OS -ne 'Windows_NT') { throw 'This helper configures a Windows CA and must run on Windows.' }
if (-not (Test-Path -LiteralPath $OutDir)) { [void](New-Item -ItemType Directory -Path $OutDir -Force) }

$state = [ordered]@{
    StartedAt          = (Get-Date -Format 'dd/MM/yyyy HH:mm:ss')
    CaConfig           = $CaConfig
    KraTemplateName    = $KraTemplateName
    KraThumbprint      = $null
    KraPfxPath         = $null
    TemplateName       = $ArchivalTemplateName
    TemplateCreated    = $false
    RegistryTouched    = $false
    BeforeKraCount     = $before.Count
}

try {
    Write-Step 'Issue the KRA certificate'
    $kraCert = New-KraCertificate -Template $KraTemplateName -SubjectMatch $KraSubjectMatch
    $state.KraThumbprint = $kraCert.Thumbprint
    Write-Note ("Thumbprint: {0}, notAfter: {1}" -f $kraCert.Thumbprint, $kraCert.NotAfter)

    $pfxPath = Join-Path $OutDir 'kra.pfx'
    $exported = Export-KraCertificate -Certificate $kraCert -Password $KraPfxPassword -Path $pfxPath
    if ($exported) { $state.KraPfxPath = $exported }

    Write-Step 'Register the KRA certificate with the CA'
    $ok = Add-KraToCa -Thumbprint $kraCert.Thumbprint -AttemptRegistry:$AttemptRegistryKra -RestartService:$RestartCa
    if ($AttemptRegistryKra) { $state.RegistryTouched = $true }
    if (-not $ok) {
        Write-Host 'KRA registration is not complete. Finish the certsrv.msc step and re-run with -Execute.' -ForegroundColor Yellow
    }

    if (-not $SkipTemplateCopy) {
        Write-Step "Create and publish '$ArchivalTemplateName'"
        $created = New-ArchivalTemplate -SourceName $SourceTemplateName -NewName $ArchivalTemplateName -ConfigurationDn $ForestDn -Oid $TemplateOid -EnrollPrincipal $EnrollPrincipal
        $state.TemplateCreated = $created
        $null = Publish-Template -Name $ArchivalTemplateName
    }

    Write-Step 'CA key archival state (after)'
    $after = Get-CaKraState
    Write-Note ("KRA count: {0}, used: {1}" -f $after.Count, $after.Used)

    Write-Host ''
    Write-Host 'Next: enroll LAB\alice for the archival template, then run krarecover.' -ForegroundColor Green
    Write-Host ("State file: {0}" -f $script:StatePath)
    Write-Host 'Rollback: .\Enable-KeyArchivalLab.ps1 -Rollback -Execute'
}
finally {
    Save-LabState -State $state
}
