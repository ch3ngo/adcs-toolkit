<#
.SYNOPSIS
Shared helpers for the AD CS audit detection pack.

.DESCRIPTION
Dot-sourced by Get-AdcsAuditReadiness.ps1, Enable-AdcsAudit.ps1 and
Test-AdcsTemplateAudit.ps1. Windows PowerShell 5.1 compatible. Everything
here is read-only except Set-AdcsAuditPolState, which the enabler calls
explicitly.

Constants and their sources:
  0x200000  EDITF_AUDITCERTTEMPLATELOAD    MS-WCCE 3.1.1.2.1 / CA policy EditFlags
  0x80      CT_FLAG_IS_CA                  MS-CRTD 2.4, template flags
  0x800     CT_FLAG_IS_CROSS_CA            MS-CRTD 2.4, template flags
  0x1000    CT_FLAG_DONOTPERSISTINDB       MS-CRTD 2.4, template flags
  0x80000   CT_FLAG_NO_SECURITY_EXTENSION  MS-CRTD 2.4, msPKI-Enrollment-Flag
#>

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:AdcsEditFlagsAuditCertTemplateLoad = 0x200000
$script:AdcsEventIdsTemplateAudit = @(4898, 4899, 4900)

function Test-AdcsAdministrator {
    [CmdletBinding()]
    param()

    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        # Not Windows (for example pwsh on Linux during syntax checks).
        return $false
    }
}

function Get-AdcsCaName {
    [CmdletBinding()]
    param(
        [string]$CAName
    )

    if ($CAName) { return $CAName }

    $configRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
    try {
        if (-not (Test-Path -LiteralPath $configRoot)) {
            return $null
        }
    }
    catch {
        return $null
    }

    # A CA configuration key always has a PolicyModules child; it does not
    # have a "Policy" child (certutil's "policy\" path is an alias for
    # PolicyModules\<module>.Policy). Filtering on "Policy" found nothing on
    # Server 2022 and made every CA look absent.
    $candidates = Get-ChildItem -LiteralPath $configRoot -ErrorAction SilentlyContinue |
        Where-Object { Test-Path -LiteralPath (Join-Path $_.PSPath 'PolicyModules') }

    foreach ($candidate in $candidates) {
        $props = Get-ItemProperty -LiteralPath $candidate.PSPath -ErrorAction SilentlyContinue
        if ($props -and $props.PSObject.Properties.Name -contains 'Active' -and $props.Active -eq 1) {
            return $candidate.PSChildName
        }
    }

    if ($candidates) { return $candidates[0].PSChildName }
    return $null
}

function Get-AdcsCaPolicyState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$CAName
    )

    $caKey = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$CAName"
    $policyModulesKey = Join-Path $caKey 'PolicyModules'

    # The policy module lives at PolicyModules\<module name>.Policy. Server
    # builds can carry more than one module; the one with EditFlags wins, and a
    # plain "Policy" key is only used if a future build reintroduces it.
    $policyKey = $null
    if (Test-Path -LiteralPath $policyModulesKey) {
        foreach ($module in (Get-ChildItem -LiteralPath $policyModulesKey -ErrorAction SilentlyContinue)) {
            if (Test-Path -LiteralPath (Join-Path $module.PSPath 'EditFlags')) { $policyKey = $module.PSPath; break }
        }
    }
    if (-not $policyKey) {
        $legacyPolicy = Join-Path $caKey 'Policy'
        if (Test-Path -LiteralPath $legacyPolicy) { $policyKey = $legacyPolicy }
    }
    if (-not $policyKey) {
        $policyKey = Join-Path $policyModulesKey 'CertificateAuthority_MicrosoftDefault.Policy'
    }

    $result = [pscustomobject]@{
        CAName                  = $CAName
        CAKey                   = $caKey
        PolicyKey               = $policyKey
        PolicyModulesKey        = $policyModulesKey
        Exists                  = (Test-Path -LiteralPath $policyKey)
        EditFlags               = $null
        EditFlagsHex            = $null
        AuditCertTemplateLoad   = $false
        AuditFilter             = $null
        AuditFilterHex          = $null
        ReadError               = $null
    }

    if (-not $result.Exists) { return $result }

    try {
        $policy = Get-ItemProperty -LiteralPath $policyKey -ErrorAction Stop
        if ($policy.PSObject.Properties.Name -contains 'EditFlags') {
            $result.EditFlags = [int64]$policy.EditFlags
            $result.EditFlagsHex = '0x{0:X}' -f ([int64]$policy.EditFlags)
            $result.AuditCertTemplateLoad =
                (([int64]$policy.EditFlags -band $script:AdcsEditFlagsAuditCertTemplateLoad) -ne 0)
        }
    }
    catch {
        $result.ReadError = $_.Exception.Message
    }

    try {
        $ca = Get-ItemProperty -LiteralPath $caKey -ErrorAction Stop
        if ($ca.PSObject.Properties.Name -contains 'AuditFilter') {
            $result.AuditFilter = [int64]$ca.AuditFilter
            $result.AuditFilterHex = '0x{0:X}' -f ([int64]$ca.AuditFilter)
        }
    }
    catch {
        if (-not $result.ReadError) { $result.ReadError = $_.Exception.Message }
    }

    return $result
}

function Get-AdcsAuditPolState {
    [CmdletBinding()]
    param()

    $wanted = @(
        'Certification Services',
        'Directory Service Changes',
        'Kerberos Authentication Service',
        'Registry',
        'Other System Events'
    )

    $state = [ordered]@{}
    foreach ($name in $wanted) { $state[$name] = $null }

    try {
        # /r emits CSV: Machine Name,Policy Target,Subcategory,Subcategory GUID,
        # Inclusion Setting,Exclusion Setting,Setting Value
        $raw = & auditpol.exe /get /category:* /r 2>$null
        $rows = $raw | Where-Object { $_ -match ',' } | ConvertFrom-Csv
        foreach ($row in $rows) {
            $name = $row.Subcategory
            if ($name -and $state.Contains($name)) {
                $state[$name] = $row.'Inclusion Setting'
            }
        }
    }
    catch {
        Write-Verbose "auditpol query failed: $($_.Exception.Message)"
    }

    return $state
}

function Get-AdcsAuditPolGuidFallback {
    <#
    Subcategory GUIDs from the auditpol matrix. Used only when the localized
    subcategory name is not found by Get-AdcsAuditPolState. Lab wave confirms
    these against the target locale before any report quotes them.
    #>
    [CmdletBinding()]
    param()

    return @{
        'Certification Services'          = '{0CCE9221-69AE-11D9-BED3-505054503030}'
        'Directory Service Changes'       = '{0CCE923C-69AE-11D9-BED3-505054503030}'
        'Kerberos Authentication Service' = '{0CCE9242-69AE-11D9-BED3-505054503030}'
        'Registry'                        = '{0CCE921E-69AE-11D9-BED3-505054503030}'
        'Other System Events'             = '{0CCE9214-69AE-11D9-BED3-505054503030}'
    }
}

function Set-AdcsAuditPolState {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Subcategory,
        [ValidateSet('No Auditing', 'Success', 'Failure', 'Success and Failure')]
        [string]$Setting
    )

    $success = 'disable'
    $failure = 'disable'
    switch ($Setting) {
        'Success'               { $success = 'enable' }
        'Failure'               { $failure = 'enable' }
        'Success and Failure'   { $success = 'enable'; $failure = 'enable' }
    }

    if ($PSCmdlet.ShouldProcess($Subcategory, "Set audit policy to '$Setting'")) {
        $output = & auditpol.exe /set /subcategory:"$Subcategory" /success:$success /failure:$failure 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol failed for '$Subcategory' ($LASTEXITCODE): $output"
        }
    }
}

function Get-AdcsSaclSummary {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string]$Label = $Path
    )

    $result = [pscustomobject]@{
        Label            = $Label
        Path             = $Path
        Readable         = $false
        HasAuditRules    = $false
        AuditRuleCount   = 0
        Principals       = $null
        Error            = $null
    }

    try {
        $acl = Get-Acl -Path $Path -Audit -ErrorAction Stop
        $rules = @($acl.Audit | Where-Object { $_.AuditFlags -ne 'None' })
        $result.Readable = $true
        $result.AuditRuleCount = $rules.Count
        $result.HasAuditRules = ($rules.Count -gt 0)
        if ($rules.Count -gt 0) {
            $result.Principals = (($rules | ForEach-Object { $_.IdentityReference.Value }) | Select-Object -Unique) -join '; '
        }
    }
    catch {
        # No AD: drive (RSAT not installed on this host): read the SACL straight
        # from LDAP with the underlying directory entry.
        $dn = $Path -replace '^AD:\\', ''
        try {
            $entry = [ADSI]"LDAP://$dn"
            if (-not $entry.psbase.ObjectSecurity) {
                throw 'no security descriptor readable over LDAP (SACL needs SeSecurityPrivilege or an AD: drive)'
            }
            $ldapRules = @($entry.psbase.ObjectSecurity.GetAuditRules($true, $false, [System.Security.Principal.SecurityIdentifier]) |
                Where-Object { $_.AuditFlags -ne 'None' })
            $result.Readable = $true
            $result.AuditRuleCount = $ldapRules.Count
            $result.HasAuditRules = ($ldapRules.Count -gt 0)
            if ($ldapRules.Count -gt 0) {
                $names = foreach ($r in $ldapRules) {
                    try { $r.IdentityReference.Translate([System.Security.Principal.NTAccount]).Value }
                    catch { $r.IdentityReference.Value }
                }
                $result.Principals = ($names | Select-Object -Unique) -join '; '
            }
        }
        catch {
            $result.Error = $_.Exception.Message
        }
    }

    return $result
}

function Get-AdcsConfigurationNamingContext {
    [CmdletBinding()]
    param()

    # [ADSI]'LDAP://RootDSE' returns an entry with no properties on a member
    # server that has no default naming context bound (which is the case on a
    # CA01 that only has the AD CS management tools). Bind the DirectoryEntry
    # directly, then fall back to the CA's own DSConfigDN registry value.
    try {
        $rootDse = New-Object System.DirectoryServices.DirectoryEntry('LDAP://RootDSE')
        if ($rootDse.Properties['configurationNamingContext'].Count -gt 0) {
            return [string]$rootDse.Properties['configurationNamingContext'][0]
        }
    }
    catch { }

    try {
        $caRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
        foreach ($c in (Get-ChildItem -LiteralPath $caRoot -ErrorAction SilentlyContinue)) {
            $props = Get-ItemProperty -LiteralPath $c.PSPath -ErrorAction SilentlyContinue
            if ($props -and $props.PSObject.Properties.Name -contains 'DSConfigDN' -and $props.DSConfigDN) {
                return [string]$props.DSConfigDN
            }
        }
    }
    catch { }

    return $null
}

function Get-AdcsCertificateTemplatesDN {
    [CmdletBinding()]
    param(
        [string]$ConfigurationNamingContext
    )

    $config = $ConfigurationNamingContext
    if (-not $config) { $config = Get-AdcsConfigurationNamingContext }

    if (-not $config) {
        return 'CN=Certificate Templates,CN=Public Key Services,CN=Services,<configurationNamingContext>'
    }

    return "CN=Certificate Templates,CN=Public Key Services,CN=Services,$config"
}

function Get-AdcsEventReadiness {
    <#
    Returns one row per event ID with the state of the prerequisite that
    actually gates it. 'Partial' means the audit policy is on but a per-object
    SACL or a per-operation condition still has to be true at the time.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Policy,
        [Parameter(Mandatory = $true)]$AuditPol
    )

    $certSvc = $AuditPol['Certification Services']
    $dsChanges = $AuditPol['Directory Service Changes']
    $kerberos = $AuditPol['Kerberos Authentication Service']
    $registry = $AuditPol['Registry']
    $otherSystem = $AuditPol['Other System Events']

    $certSvcOk = ($certSvc -match 'Success')
    $dsOk = ($dsChanges -match 'Success')
    $kerberosOk = ($kerberos -match 'Success')
    $registryOk = ($registry -match 'Success')
    $otherOk = ($otherSystem -match 'Success')

    $auditFilterOk = ($null -ne $Policy.AuditFilter -and [int64]$Policy.AuditFilter -ne 0)
    $caBase = ($auditFilterOk -and $certSvcOk)
    $templateOk = ($caBase -and $Policy.AuditCertTemplateLoad)

    $auditPolUnknown = ($null -eq $certSvc -and $null -eq $dsChanges)
    $templateAuditValue = if ($null -ne $Policy.EditFlags) { $Policy.EditFlagsHex } else { 'unreadable' }

    $rows = New-Object System.Collections.Generic.List[object]

    function Add-Row {
        param($EventID, $Log, $HostRole, $Meaning, $State, $Prerequisite)
        $rows.Add([pscustomobject]@{
            EventID      = $EventID
            Log          = $Log
            Host         = $HostRole
            Meaning      = $Meaning
            State        = $State
            Prerequisite = $Prerequisite
        })
    }

    Add-Row 4886 'Security' 'CA' 'Certificate request received' `
        ($(if ($caBase) { 'Yes' } elseif ($auditPolUnknown) { 'Unknown' } else { 'No' })) `
        'CA AuditFilter nonzero + Certification Services auditing'

    Add-Row 4887 'Security' 'CA' 'Request approved, certificate issued' `
        ($(if ($caBase) { 'Yes' } elseif ($auditPolUnknown) { 'Unknown' } else { 'No' })) `
        'CA AuditFilter nonzero + Certification Services auditing'

    Add-Row 4888 'Security' 'CA' 'Request denied' `
        ($(if ($caBase) { 'Yes' } elseif ($auditPolUnknown) { 'Unknown' } else { 'No' })) `
        'CA AuditFilter nonzero + Certification Services auditing'

    Add-Row 4889 'Security' 'CA' 'Request set to pending' `
        ($(if ($caBase) { 'Yes' } elseif ($auditPolUnknown) { 'Unknown' } else { 'No' })) `
        'CA AuditFilter nonzero + Certification Services auditing'

    Add-Row 4890 'Security' 'CA' 'Certificate manager / officer settings changed' `
        ($(if ($caBase) { 'Yes' } elseif ($auditPolUnknown) { 'Unknown' } else { 'No' })) `
        'CA AuditFilter nonzero + Certification Services auditing'

    Add-Row 4891 'Security' 'CA' 'CA configuration entry changed (EditFlags, templates)' `
        ($(if ($caBase) { 'Yes' } elseif ($auditPolUnknown) { 'Unknown' } else { 'No' })) `
        'CA AuditFilter nonzero + Certification Services auditing'

    Add-Row 4892 'Security' 'CA' 'CA property changed' `
        ($(if ($caBase) { 'Yes' } elseif ($auditPolUnknown) { 'Unknown' } else { 'No' })) `
        'CA AuditFilter nonzero + Certification Services auditing'

    Add-Row 4896 'Security' 'CA' 'Rows deleted from the CA database' `
        ($(if ($caBase) { 'Yes' } elseif ($auditPolUnknown) { 'Unknown' } else { 'No' })) `
        'CA AuditFilter nonzero + Certification Services auditing'

    Add-Row 4898 'Security' 'CA' 'CA loaded a certificate template' `
        ($(if ($templateOk) { 'Yes' } elseif ($auditPolUnknown) { 'Unknown' } else { 'No' })) `
        "EDITF_AUDITCERTTEMPLATELOAD set (EditFlags $templateAuditValue) + CA audit"

    Add-Row 4899 'Security' 'CA' 'Certificate template updated' `
        ($(if ($templateOk) { 'Yes' } elseif ($auditPolUnknown) { 'Unknown' } else { 'No' })) `
        "EDITF_AUDITCERTTEMPLATELOAD set (EditFlags $templateAuditValue) + CA audit"

    Add-Row 4900 'Security' 'CA' 'Template security descriptor updated' `
        ($(if ($templateOk) { 'Yes' } elseif ($auditPolUnknown) { 'Unknown' } else { 'No' })) `
        "EDITF_AUDITCERTTEMPLATELOAD set (EditFlags $templateAuditValue) + CA audit"

    Add-Row 5136 'Security' 'DC' 'Directory object modified' `
        ($(if ($dsOk) { 'Yes' } elseif ($auditPolUnknown) { 'Unknown' } else { 'No' })) `
        'Directory Service Changes auditing on the DC holding the object'

    Add-Row 4657 'Security' 'CA/DC' 'Registry value modified' `
        ($(if ($registryOk) { 'Partial' } elseif ($auditPolUnknown) { 'Unknown' } else { 'No' })) `
        'Registry auditing + SACL on the specific key (checked below for PolicyModules)'

    Add-Row 4876 'Security' 'CA' 'CA backup started' `
        ($(if ($caBase) { 'Partial' } elseif ($auditPolUnknown) { 'Unknown' } else { 'No' })) `
        'CA audit + backup includes the database or log (key-only backup does not fire)'

    Add-Row 4877 'Security' 'CA' 'CA backup completed' `
        ($(if ($caBase) { 'Partial' } elseif ($auditPolUnknown) { 'Unknown' } else { 'No' })) `
        'CA audit + backup includes the database or log (key-only backup does not fire)'

    Add-Row 5058 'Security' 'CA' 'Key file operation' `
        ($(if ($otherOk) { 'Partial' } elseif ($auditPolUnknown) { 'Unknown' } else { 'No' })) `
        'Audit Other System Events (mapping to CNG/KSP is UNVERIFIED, confirm in lab)'

    Add-Row 5061 'Security' 'CA' 'Cryptographic operation' `
        ($(if ($otherOk) { 'Partial' } elseif ($auditPolUnknown) { 'Unknown' } else { 'No' })) `
        'Audit Other System Events (provider dependent, UNVERIFIED)'

    Add-Row 4768 'Security' 'DC' 'TGT requested, certificate fields when PKINIT is used' `
        ($(if ($kerberosOk) { 'Yes' } elseif ($auditPolUnknown) { 'Unknown' } else { 'No' })) `
        'Kerberos Authentication Service auditing'

    Add-Row 39 'System' 'DC' 'KDC strong mapping failure (modern builds)' `
        'Yes' 'System log, not audit gated; appears only on a mapping condition'

    Add-Row 40 'System' 'DC' 'Certificate predates the account (compatibility mode)' `
        'Yes' 'System log, not audit gated; appears only on a mapping condition'

    Add-Row 41 'System' 'DC' 'Certificate SID mismatch (older builds)' `
        'Yes' 'System log, not audit gated; appears only on a mapping condition'

    return $rows.ToArray()
}
