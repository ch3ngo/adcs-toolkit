<#
.SYNOPSIS
Enables the AD CS and directory audit settings required by the detection pack.

.DESCRIPTION
Sets, on the CA:
  - policy\EditFlags |= 0x200000 (EDITF_AUDITCERTTEMPLATELOAD) -> 4898/4899/4900
  - CA\AuditFilter |= 127 -> all certificate services audit classes
  - auditpol: Certification Services, Directory Service Changes,
    Kerberos Authentication Service, Registry, Other System Events

The previous state is written to a JSON file so -Rollback can restore it.
A Certificate Services restart is required for the CA registry values and is
reported, not performed unless -RestartService is given. The registry SACL on
the DC-local NTAuth store (needed for the 4657 rule) is added when that key
exists; 4662 still needs directory SACLs, which LAB-CHECKLIST.md covers.

.PARAMETER CAName
CA common name. Auto-detected when omitted.

.PARAMETER StatePath
Where to write the prior-state JSON. Defaults to adcs-audit-state.json next
to this script.

.PARAMETER SuccessOnly
Enable success auditing only. Failure auditing on Certification Services is
high volume; the default enables both because failed requests are useful for
relay and denial tuning.

.PARAMETER RestartService
Restart the certsvc service after changing the registry values.

.PARAMETER Rollback
Restore the state recorded in StatePath and exit. Combine with -RestartService.

.EXAMPLE
.\Enable-AdcsAudit.ps1 -WhatIf

.EXAMPLE
.\Enable-AdcsAudit.ps1 -RestartService

.EXAMPLE
.\Enable-AdcsAudit.ps1 -Rollback -RestartService

.NOTES
Run elevated on the CA. For the DC side (Directory Service Changes), run it on
a DC or apply the equivalent GPO; the script only touches the local audit
policy with auditpol.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [string]$CAName,
    [string]$StatePath = (Join-Path $PSScriptRoot 'adcs-audit-state.json'),
    [switch]$SuccessOnly,
    [switch]$RestartService,
    [switch]$Rollback,
    [switch]$DirectoryOnly
)

. (Join-Path $PSScriptRoot 'AdcsAudit.Common.ps1')

$subcategories = @(
    'Certification Services',
    'Directory Service Changes',
    'Kerberos Authentication Service',
    'Registry',
    'Other System Events'
)

$targetSetting = if ($SuccessOnly) { 'Success' } else { 'Success and Failure' }

function Set-AdcsRegDword {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][int64]$Value
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Registry path not found: $Path"
    }

    $existing = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $existing) {
        if ($PSCmdlet.ShouldProcess("$Path\$Name", "Create DWORD $Value")) {
            New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
        }
    }
    else {
        if ($PSCmdlet.ShouldProcess("$Path\$Name", "Set DWORD $Value (was $($existing.$Name))")) {
            Set-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -Type DWord
        }
    }
}


function Set-AdcsNTAuthStoreSacl {
    <#
    Adds a Success+Failure audit ACE for Everyone on the DC-local NTAuth store
    the KDC reads live, so a write to it produces 4657. Item 25 (R2 re-test)
    measured the resulting event: the auto-enrollment sync writes the thumbprint
    subkey and its Blob value as the computer account. Returns the prior audit
    SDDL so -Rollback can restore it; returns $null when the key is absent.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    $key = 'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuth\Certificates'
    if (-not (Test-Path -LiteralPath $key)) { return $null }

    $acl = Get-Acl -Path $key -Audit
    $before = $acl.Sddl
    $already = $false
    foreach ($r in $acl.Audit) {
        if ($r.IdentityReference.Value -eq 'Everyone' -and
            ($r.RegistryRights -band [System.Security.AccessControl.RegistryRights]::SetValue)) {
            $already = $true
        }
    }
    if (-not $already) {
        $rule = New-Object System.Security.AccessControl.RegistryAuditRule(
            'Everyone',
            [System.Security.AccessControl.RegistryRights]'SetValue, CreateSubKey, Delete, ChangePermissions',
            [System.Security.AccessControl.InheritanceFlags]'ContainerInherit',
            [System.Security.AccessControl.PropagationFlags]'None',
            [System.Security.AccessControl.AuditFlags]'Success, Failure')
        $acl.AddAuditRule($rule)
        if ($PSCmdlet.ShouldProcess($key, 'Add Everyone audit ACE (4657 on the NTAuth store)')) {
            Set-Acl -Path $key -AclObject $acl
            Write-Host "NTAuth store SACL added on $key"
        }
    }
    else {
        Write-Host "NTAuth store SACL already present on $key"
    }
    return $before
}

if (-not (Test-AdcsAdministrator)) {
    Write-Warning 'Not elevated. Registry writes and auditpol changes will fail.'
}

if ($Rollback) {
    if (-not (Test-Path -LiteralPath $StatePath)) {
        throw "No state file at $StatePath; cannot roll back."
    }

    $state = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
    Write-Host "Rolling back audit state recorded $($state.Timestamp) on $($state.Computer), CA $($state.CAName)."

    if ($null -ne $state.EditFlags.Before) {
        Set-AdcsRegDword -Path $state.PolicyKey -Name 'EditFlags' -Value ([int64]$state.EditFlags.Before)
    }
    if ($null -ne $state.AuditFilter.Before) {
        Set-AdcsRegDword -Path $state.CAKey -Name 'AuditFilter' -Value ([int64]$state.AuditFilter.Before)
    }

    foreach ($name in $subcategories) {
        $property = $state.AuditPol.PSObject.Properties[$name]
        if ($null -eq $property -or $null -eq $property.Value) { continue }
        if ($property.Value -notin @('No Auditing', 'Success', 'Failure', 'Success and Failure')) {
            Write-Warning "Cannot restore '$name': recorded value '$($property.Value)' is not an auditpol setting."
            continue
        }
        Set-AdcsAuditPolState -Subcategory $name -Setting $property.Value
    }

    if ($state.NTAuthSaclBefore) {
        $key = 'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuth\Certificates'
        if (Test-Path -LiteralPath $key) {
            $acl = Get-Acl -Path $key -Audit
            $acl.SetSecurityDescriptorSddlForm([string]$state.NTAuthSaclBefore, 'Audit')
            Set-Acl -Path $key -AclObject $acl
            Write-Host 'NTAuth store SACL restored.'
        }
    }

    if ($RestartService) {
        if ($PSCmdlet.ShouldProcess('certsvc', 'Restart Certificate Services')) {
            Restart-Service -Name certsvc -Force
            Write-Host 'Certificate Services restarted.'
        }
    }
    else {
        Write-Host 'Registry values restored. Restart certsvc for EditFlags/AuditFilter to take effect: Restart-Service certsvc'
    }
    return
}

# -DirectoryOnly: the DC side of the pack. A DC has no CertSvc configuration,
# so the CA registry work is skipped and only the auditpol subcategories are
# applied. Directory Service Changes is the one that matters there (5136).
if ($DirectoryOnly) {
    $auditBefore = Get-AdcsAuditPolState
    Write-Host "Directory-only mode on $($env:COMPUTERNAME): no CA on this host, audit policy only."
    $desired = [ordered]@{}
    foreach ($name in $subcategories) {
        $before = $auditBefore[$name]
        if ($null -eq $before) {
            Write-Warning "auditpol did not report '$name'; the subcategory name may be localized. Skipping."
            $desired[$name] = $null
            continue
        }
        if ($before -ne $targetSetting) {
            Set-AdcsAuditPolState -Subcategory $name -Setting $targetSetting
        }
        $desired[$name] = $targetSetting
    }
    $ntauthSaclBefore = Set-AdcsNTAuthStoreSacl
    $stateObject = [pscustomobject]@{
        Schema         = 1
        Timestamp      = (Get-Date).ToString('s')
        Computer       = $env:COMPUTERNAME
        CAName         = $null
        Mode           = 'DirectoryOnly'
        NTAuthSaclBefore = $ntauthSaclBefore
        AuditPol       = [pscustomobject]$auditBefore
        TargetAuditPol = [pscustomobject]$desired
    }
    if ($PSCmdlet.ShouldProcess($StatePath, 'Write prior-state JSON')) {
        $stateObject | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $StatePath -Encoding UTF8
        Write-Host "Prior state written to $StatePath"
    }
    Write-Host 'Done. Verify with Get-AdcsAuditReadiness.ps1 -DirectoryOnly.'
    return
}

if (-not $CAName) { $CAName = Get-AdcsCaName }
if (-not $CAName) {
    throw 'No Certificate Services configuration found on this host and no -CAName supplied.'
}

$policy = Get-AdcsCaPolicyState -CAName $CAName
if (-not $policy.Exists) { throw "CertSvc policy key not found for CA '$CAName'." }
if ($null -eq $policy.EditFlags) { throw "Could not read Policy\EditFlags for CA '$CAName'." }

$auditBefore = Get-AdcsAuditPolState

$newEditFlags = [int64]$policy.EditFlags -bor $script:AdcsEditFlagsAuditCertTemplateLoad
$newAuditFilter = if ($null -eq $policy.AuditFilter) { 127 } else { [int64]$policy.AuditFilter -bor 127 }

$editFlagsChanged = ($newEditFlags -ne [int64]$policy.EditFlags)
$auditFilterChanged = ($null -eq $policy.AuditFilter -or $newAuditFilter -ne [int64]$policy.AuditFilter)

Write-Host "CA: $CAName on $($env:COMPUTERNAME)"
Write-Host ("EditFlags : {0} -> {1} (0x200000 {2})" -f $policy.EditFlags, $newEditFlags, $(if ($policy.AuditCertTemplateLoad) { 'already set' } else { 'being set' }))
Write-Host ("AuditFilter: {0} -> {1}" -f $policy.AuditFilter, $newAuditFilter)

if ($editFlagsChanged) {
    Set-AdcsRegDword -Path $policy.PolicyKey -Name 'EditFlags' -Value $newEditFlags
}
if ($auditFilterChanged) {
    Set-AdcsRegDword -Path $policy.CAKey -Name 'AuditFilter' -Value $newAuditFilter
}

$auditAfterDesired = [ordered]@{}
foreach ($name in $subcategories) {
    $before = $auditBefore[$name]
    if ($null -eq $before) {
        Write-Warning "auditpol did not report '$name'; the subcategory name may be localized. Skipping."
        $auditAfterDesired[$name] = $null
        continue
    }
    if ($before -ne $targetSetting) {
        Set-AdcsAuditPolState -Subcategory $name -Setting $targetSetting
    }
    $auditAfterDesired[$name] = $targetSetting
}

$restartRequired = ($editFlagsChanged -or $auditFilterChanged)
$restartPerformed = $false

if ($RestartService -and $restartRequired) {
    if ($PSCmdlet.ShouldProcess('certsvc', 'Restart Certificate Services')) {
        Restart-Service -Name certsvc -Force
        $restartPerformed = $true
        Write-Host 'Certificate Services restarted.'
    }
}

$ntauthSaclBefore = Set-AdcsNTAuthStoreSacl
$stateObject = [pscustomobject]@{
    Schema          = 1
    Timestamp       = (Get-Date).ToString('s')
    Computer        = $env:COMPUTERNAME
    CAName          = $CAName
    NTAuthSaclBefore = $ntauthSaclBefore
    CAKey           = $policy.CAKey
    PolicyKey       = $policy.PolicyKey
    EditFlags       = [pscustomobject]@{ Before = $policy.EditFlags; After = $newEditFlags }
    AuditFilter     = [pscustomobject]@{ Before = $policy.AuditFilter; After = $newAuditFilter }
    AuditPol        = [pscustomobject]$auditBefore
    TargetAuditPol  = [pscustomobject]$auditAfterDesired
    RestartRequired = $restartRequired
    RestartPerformed = $restartPerformed
}

if ($PSCmdlet.ShouldProcess($StatePath, 'Write prior-state JSON')) {
    $stateObject | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $StatePath -Encoding UTF8
    Write-Host "Prior state written to $StatePath"
}

if ($restartRequired -and -not $restartPerformed) {
    Write-Host ''
    Write-Host 'Certificate Services must be restarted before the new EditFlags/AuditFilter values take effect.'
    Write-Host '  Restart-Service certsvc'
    Write-Host 'or re-run with -RestartService. Until then 4898/4899/4900 stay silent even if readiness reports the bit set.'
}

Write-Host ''
Write-Host 'Done. Verify with Get-AdcsAuditReadiness.ps1, then run Test-AdcsTemplateAudit.ps1 against a disposable template.'
