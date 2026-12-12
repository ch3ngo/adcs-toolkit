<#
.SYNOPSIS
Reports which AD CS and directory audit events the estate will actually produce.

.DESCRIPTION
Run on the CA (and on a DC for the directory side). It reads, without
changing anything:

  - policy\EditFlags, for EDITF_AUDITCERTTEMPLATELOAD (0x200000)
  - the CA AuditFilter value
  - auditpol state for Certification Services, Directory Service Changes,
    Kerberos Authentication Service, Registry and Other System Events
  - SACL presence on CN=Certificate Templates and on the CA PolicyModules key

and prints one table of "events you will actually receive" (4886 through
5061, plus KDC 39/40/41) with the prerequisite that gates each one.

.PARAMETER CAName
CA common name. Auto-detected from the CertSvc configuration key when omitted.

.PARAMETER CertificateTemplatesDN
DN of the Certificate Templates container. Derived from RootDSE when omitted.

.PARAMETER Json
Emit a single JSON object instead of the tables.

.PARAMETER PassThru
Return the result object to the pipeline.

.EXAMPLE
.\Get-AdcsAuditReadiness.ps1

.EXAMPLE
.\Get-AdcsAuditReadiness.ps1 -Json | Out-File readiness.json -Encoding utf8

.NOTES
Readiness is not the same as detection coverage: 4899 and 4900 are also not
real time, they fire on the next enrollment after a template change, and are
lost if the CA restarts first. Use 5136 with Directory Service Changes
auditing for template changes that must be seen immediately.
#>
[CmdletBinding()]
param(
    [string]$CAName,
    [string]$CertificateTemplatesDN,
    [string]$ConfigurationNamingContext,
    [switch]$Json,
    [switch]$PassThru
)

. (Join-Path $PSScriptRoot 'AdcsAudit.Common.ps1')

$computer = $env:COMPUTERNAME
$isAdmin = Test-AdcsAdministrator

if (-not $CAName) { $CAName = Get-AdcsCaName }

$policy = $null
if ($CAName) {
    $policy = Get-AdcsCaPolicyState -CAName $CAName
}

$auditPol = Get-AdcsAuditPolState

if (-not $ConfigurationNamingContext) {
    $ConfigurationNamingContext = Get-AdcsConfigurationNamingContext
}
if (-not $CertificateTemplatesDN) {
    $CertificateTemplatesDN = Get-AdcsCertificateTemplatesDN -ConfigurationNamingContext $ConfigurationNamingContext
}

$sacls = New-Object System.Collections.Generic.List[object]

if ($CertificateTemplatesDN -notmatch '<configurationNamingContext>') {
    $templatePath = "AD:\$CertificateTemplatesDN"
    $sacls.Add((Get-AdcsSaclSummary -Path $templatePath -Label 'Certificate Templates container'))
}
else {
    $sacls.Add([pscustomobject]@{
        Label          = 'Certificate Templates container'
        Path           = $CertificateTemplatesDN
        Readable       = $false
        HasAuditRules  = $false
        AuditRuleCount = 0
        Principals     = $null
        Error          = 'Configuration naming context not available (no AD access from this host)'
    })
}

if ($policy -and $policy.Exists) {
    $sacls.Add((Get-AdcsSaclSummary -Path $policy.PolicyModulesKey -Label 'CA PolicyModules registry key'))
}
else {
    $sacls.Add([pscustomobject]@{
        Label          = 'CA PolicyModules registry key'
        Path           = '(not found)'
        Readable       = $false
        HasAuditRules  = $false
        AuditRuleCount = 0
        Principals     = $null
        Error          = 'Certificate Services configuration not found on this host'
    })
}

if ($policy -and $policy.Exists) {
    $events = Get-AdcsEventReadiness -Policy $policy -AuditPol $auditPol
}
else {
    # No CA on this host: still report the directory and DC-side events.
    $syntheticPolicy = [pscustomobject]@{
        CAName                = '(none)'
        EditFlags             = $null
        EditFlagsHex          = $null
        AuditCertTemplateLoad = $false
        AuditFilter           = 0
    }
    $events = Get-AdcsEventReadiness -Policy $syntheticPolicy -AuditPol $auditPol |
        Where-Object { $_.Host -ne 'CA' }
}

$notes = New-Object System.Collections.Generic.List[string]
if (-not $isAdmin) {
    $notes.Add('Not running elevated: SACL reads and auditpol changes may report access denied.')
}
if ($policy -and $policy.Exists -and -not $policy.AuditCertTemplateLoad) {
    $notes.Add('EDITF_AUDITCERTTEMPLATELOAD is not set: 4898, 4899 and 4900 will not be logged. Run Enable-AdcsAudit.ps1.')
}
if ($policy -and $policy.Exists -and ($null -ne $policy.AuditFilter) -and $policy.AuditFilter -eq 0) {
    $notes.Add('CA AuditFilter is 0: no CA-side certificate services events will be logged, regardless of auditpol.')
}
if ($null -eq $auditPol['Certification Services']) {
    $notes.Add('auditpol returned no value for Certification Services; the subcategory name may be localized. Use the GUID fallback in lab.')
}
if ($policy -and -not $policy.Exists) {
    $notes.Add("CertSvc configuration for CA '$CAName' not found on $computer; this looks like a non-CA host.")
}
$notes.Add('4899/4900 are not real time and depend on the next enrollment; 5136 with Directory Service Changes auditing is the real-time path.')

$result = [pscustomobject]@{
    Timestamp                  = (Get-Date).ToString('s')
    Computer                   = $computer
    IsAdministrator            = $isAdmin
    CAName                     = $CAName
    Policy                     = $policy
    AuditPol                   = $auditPol
    Sacls                      = $sacls.ToArray()
    Events                     = $events
    Notes                      = $notes.ToArray()
}

if ($Json) {
    $result | ConvertTo-Json -Depth 6
    if ($PassThru) { return $result }
    return
}

Write-Host ''
Write-Host "AD CS audit readiness on $computer ($(if ($isAdmin) { 'elevated' } else { 'not elevated' }))" -ForegroundColor Cyan
Write-Host ('=' * 78)

if ($policy -and $policy.Exists) {
    Write-Host ''
    Write-Host "CA: $($policy.CAName)"
    Write-Host ("  EditFlags              : {0} ({1})" -f $policy.EditFlags, $policy.EditFlagsHex)
    Write-Host ("  EDITF_AUDITCERTTEMPLATELOAD (0x200000): {0}" -f $(if ($policy.AuditCertTemplateLoad) { 'SET' } else { 'NOT SET' })) `
        -ForegroundColor $(if ($policy.AuditCertTemplateLoad) { 'Green' } else { 'Yellow' })
    Write-Host ("  AuditFilter            : {0} ({1})" -f $policy.AuditFilter, $policy.AuditFilterHex)
}
else {
    Write-Host ''
    Write-Host 'CA: not present on this host (directory and DC-side events only).'
}

Write-Host ''
Write-Host 'Audit policy (auditpol)'
$auditPol.GetEnumerator() | ForEach-Object {
    $value = if ($null -eq $_.Value) { 'unknown (localized name?)' } else { $_.Value }
    Write-Host ("  {0,-32} {1}" -f $_.Key, $value)
}

Write-Host ''
Write-Host 'SACL presence'
foreach ($sacl in $sacls) {
    $state = if ($sacl.HasAuditRules) { "SACL present ($($sacl.AuditRuleCount) rule(s))" }
             elseif ($sacl.Readable) { 'readable, no audit rules' }
             else { "unreadable: $($sacl.Error)" }
    Write-Host ("  {0,-34} {1}" -f $sacl.Label, $state)
    if ($sacl.Principals) { Write-Host ("      principals: {0}" -f $sacl.Principals) }
}

Write-Host ''
Write-Host 'Events you will actually receive'
Write-Host ''
$events |
    Select-Object EventID, Host, @{ Name = 'State'; Expression = { $_.State } }, Meaning, Prerequisite |
    Format-Table -AutoSize -Wrap |
    Out-Host

if ($notes.Count -gt 0) {
    Write-Host 'Notes'
    foreach ($note in $notes) { Write-Host "  - $note" }
    Write-Host ''
}

if ($PassThru) { return $result }
