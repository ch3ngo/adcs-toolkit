<#
.SYNOPSIS
Proves that template changes produce 4899 (CA) and 5136 (DC), and measures latency.

.DESCRIPTION
Changes two attributes on a disposable test template, in order:

  1. displayName  (a benign attribute write)
  2. flags        (toggled by one bit, default 0x2, on a disposable template only)

After each change it forces the CA to read the template by submitting a
certificate request for it (4899 is produced on template load, not at the
moment of the AD write), then waits for the real events with Get-WinEvent in a
polling loop (default ceiling 120 s). It records the observed latency per
event and restores the original attribute values in a finally block.

Refuses to touch the well-known default templates unless -Force is supplied.
Run it against a template created for the test (for example an ESC4-Template
clone) that nothing else uses.

.PARAMETER TemplateName
Common name of the disposable test template.

.PARAMETER TimeoutSeconds
Ceiling for each event wait. Default 120.

.PARAMETER CAComputerName
CA host that logs 4899. Defaults to the local computer.

.PARAMETER DCComputerName
DC that logs 5136 for the write. Defaults to the PDC emulator. Writes are
pinned to this DC with -Server so the event lands where we look.

.PARAMETER FlagsBit
Bit to toggle in the template flags attribute. 0x2 by default. This is a
disposable-template test; do not point it at a template in use.

.PARAMETER SkipEnrollmentTrigger
Do not submit the certreq request that forces the CA to load the template.
Use this only when you already know something else will enroll.

.PARAMETER Force
Allow running against a default template name and continue when the CA
template audit bit is not set (useful to demonstrate that 4899 is silent).

.EXAMPLE
.\Test-AdcsTemplateAudit.ps1 -TemplateName 'ADCS-Audit-Test'

.EXAMPLE
.\Test-AdcsTemplateAudit.ps1 -TemplateName 'ADCS-Audit-Test' -TimeoutSeconds 180 -CAComputerName CA01 -DCComputerName DC01

.NOTES
Requires the AD PowerShell module (RSAT) and a CA reachable by certreq. The
script writes to AD, so it is a lab tool, not a production audit tool.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$TemplateName,
    [int]$TimeoutSeconds = 120,
    [string]$CAComputerName = $env:COMPUTERNAME,
    [string]$DCComputerName,
    [string]$CAName,
    [int]$FlagsBit = 0x2,
    [switch]$SkipEnrollmentTrigger,
    [switch]$Force
)

. (Join-Path $PSScriptRoot 'AdcsAudit.Common.ps1')

$defaultTemplates = @(
    'User', 'Machine', 'DomainController', 'DomainControllerAuthentication',
    'SubCA', 'WebServer', 'Computer', 'Administrator', 'Basic EFS',
    'KerberosAuthentication', 'SmartcardLogon', 'Workstation'
)

if ($defaultTemplates -contains $TemplateName -and -not $Force) {
    throw "Refusing to modify default template '$TemplateName'. Use a disposable test template, or pass -Force if you really mean it."
}

foreach ($command in @('Get-ADObject', 'Set-ADObject')) {
    if (-not (Get-Command $command -ErrorAction SilentlyContinue)) {
        throw "$command not available. Install RSAT Active Directory PowerShell on this host."
    }
}

if (-not $CAName) { $CAName = Get-AdcsCaName }

$policy = $null
if ($CAName) { $policy = Get-AdcsCaPolicyState -CAName $CAName }
if ($policy -and $policy.Exists -and -not $policy.AuditCertTemplateLoad) {
    $message = "EDITF_AUDITCERTTEMPLATELOAD is not set on CA '$CAName'; 4899 will not be produced. Run Enable-AdcsAudit.ps1 first."
    if (-not $Force) { throw $message }
    Write-Warning $message
}

if (-not $DCComputerName) {
    try {
        $DCComputerName = (Get-ADDomain -ErrorAction Stop).PDCEmulator
    }
    catch {
        throw 'Could not resolve a DC. Pass -DCComputerName.'
    }
}

$templatesDN = Get-AdcsCertificateTemplatesDN
if ($templatesDN -match '<configurationNamingContext>') {
    throw 'Could not resolve the Configuration naming context. Run on a domain-joined host.'
}

$template = Get-ADObject -Server $DCComputerName -SearchBase $templatesDN `
    -Filter "name -eq '$TemplateName'" -Properties displayName, flags, objectClass -ErrorAction Stop |
    Select-Object -First 1

if (-not $template) { throw "Template '$TemplateName' not found under $templatesDN." }
if ($template.objectClass -notcontains 'pKICertificateTemplate') {
    throw "Object '$TemplateName' is not a pKICertificateTemplate (objectClass: $($template.objectClass -join ','))."
}

$templateDN = $template.DistinguishedName
$originalDisplayName = [string]$template.displayName
$originalFlags = if ($null -ne $template.flags) { [int64]$template.flags } else { 0 }
$newFlags = $originalFlags -bxor $FlagsBit

Write-Host "Template : $TemplateName"
Write-Host "DN       : $templateDN"
Write-Host "CA       : $CAComputerName / $CAName"
Write-Host "DC       : $DCComputerName"
Write-Host "displayName: '$originalDisplayName'"
Write-Host ("flags    : {0} (0x{0:X}) -> {1} (0x{1:X})" -f $originalFlags, $newFlags)

function Wait-AdcsEvent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$ComputerName,
        [Parameter(Mandatory = $true)][string]$LogName,
        [Parameter(Mandatory = $true)][int]$EventId,
        [Parameter(Mandatory = $true)][datetime]$Since,
        [int]$CeilingSeconds = 120,
        [string]$MessageMatch
    )

    # Two seconds of slack for clock granularity between hosts.
    $from = $Since.ToUniversalTime().AddSeconds(-2).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $xpath = "*[System[(EventID=$EventId) and TimeCreated[@SystemTime>='$from']]]"
    $deadline = (Get-Date).AddSeconds($CeilingSeconds)

    while ((Get-Date) -lt $deadline) {
        try {
            $events = Get-WinEvent -ComputerName $ComputerName -LogName $LogName `
                -FilterXPath $xpath -MaxEvents 50 -ErrorAction Stop
        }
        catch {
            # No matching event yet is a normal condition, not a failure.
            $events = $null
        }

        if ($events) {
            if (-not $MessageMatch) { return $events | Select-Object -First 1 }
            $hit = $events | Where-Object { $_.Message -match $MessageMatch } | Select-Object -First 1
            if ($hit) { return $hit }
        }

        Start-Sleep -Seconds 3
    }

    return $null
}

function Invoke-AdcsAuditChange {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][hashtable]$Replace,
        [Parameter(Mandatory = $true)][string]$MessageFilter
    )

    Write-Host ''
    Write-Host "Change: $Label"

    $since = Get-Date
    Set-ADObject -Server $DCComputerName -Identity $templateDN -Replace $Replace -ErrorAction Stop

    if (-not $SkipEnrollmentTrigger) {
        # 4899 fires when the CA loads the template, which happens on the next
        # request that references it. Force that load with a local request.
        $infPath = Join-Path $env:TEMP "adcs-audit-test-$([guid]::NewGuid().ToString('N')).inf"
        $reqPath = [IO.Path]::ChangeExtension($infPath, '.req')
        $inf = @"
[NewRequest]
Subject = "CN=adcs-audit-test-$env:COMPUTERNAME"
KeySpec = 1
KeyLength = 2048
Exportable = FALSE
MachineKeySet = FALSE
ProviderName = "Microsoft RSA SChannel Cryptographic Provider"
ProviderType = 12
RequestType = CMC

[RequestAttributes]
CertificateTemplate = $TemplateName
"@
        try {
            Set-Content -LiteralPath $infPath -Value $inf -Encoding ASCII
            $certreqArgs = @('-new', '-q', '-f')
            if ($CAName) {
                $certreqArgs += @('-config', "$CAComputerName\$CAName")
            }
            $certreqArgs += @($infPath, $reqPath)
            & certreq.exe @certreqArgs 2>&1 | Out-Null
            Write-Verbose "certreq submitted for $TemplateName (exit $LASTEXITCODE)"
        }
        catch {
            Write-Warning "Enrollment trigger failed: $($_.Exception.Message). 4899 may not fire."
        }
        finally {
            Remove-Item -LiteralPath $infPath, $reqPath -Force -ErrorAction SilentlyContinue
        }
    }

    $caEvent = Wait-AdcsEvent -ComputerName $CAComputerName -LogName 'Security' -EventId 4899 `
        -Since $since -CeilingSeconds $TimeoutSeconds -MessageMatch $MessageFilter
    $dcEvent = Wait-AdcsEvent -ComputerName $DCComputerName -LogName 'Security' -EventId 5136 `
        -Since $since -CeilingSeconds $TimeoutSeconds -MessageMatch $MessageFilter

    $rows = @()
    foreach ($pair in @(
            @{ Event = $caEvent; Id = 4899; Host = $CAComputerName; Log = 'Security' },
            @{ Event = $dcEvent; Id = 5136; Host = $DCComputerName; Log = 'Security' }
        )) {
        $observed = ($null -ne $pair.Event)
        $latency = if ($observed) {
            [math]::Round(($pair.Event.TimeCreated.ToUniversalTime() - $since.ToUniversalTime()).TotalSeconds, 1)
        }
        else { $null }

        $rows += [pscustomobject]@{
            Change    = $Label
            EventID   = $pair.Id
            Host      = $pair.Host
            Log       = $pair.Log
            Observed  = $observed
            Latency   = $latency
            Pass      = $observed
        }
    }

    return $rows
}

$results = New-Object System.Collections.Generic.List[object]
$restoreNeeded = $false

try {
    $restoreNeeded = $true
    $results.AddRange([object[]](Invoke-AdcsAuditChange -Label 'displayName' `
        -Replace @{ displayName = "$originalDisplayName (audit test)" } `
        -MessageFilter ([regex]::Escape($TemplateName))))

    $results.AddRange([object[]](Invoke-AdcsAuditChange -Label 'flags' `
        -Replace @{ flags = $newFlags } `
        -MessageFilter ([regex]::Escape($TemplateName))))
}
finally {
    if ($restoreNeeded) {
        Write-Host ''
        Write-Host 'Restoring original attribute values'
        try {
            Set-ADObject -Server $DCComputerName -Identity $templateDN -Replace @{
                displayName = $originalDisplayName
                flags       = $originalFlags
            } -ErrorAction Stop
            Write-Host "Restored displayName='$originalDisplayName' and flags=$originalFlags."
        }
        catch {
            Write-Warning "RESTORE FAILED: $($_.Exception.Message). Restore manually: displayName='$originalDisplayName', flags=$originalFlags on $templateDN"
        }
    }
}

Write-Host ''
$results | Format-Table -AutoSize | Out-Host

$failed = @($results | Where-Object { -not $_.Pass })
if ($failed.Count -gt 0) {
    Write-Host "FAIL: $($failed.Count) assertion(s) did not observe the event within $TimeoutSeconds s." -ForegroundColor Red
    Write-Host 'Check: EditFlags bit set and certsvc restarted, Certification Services audit on the CA, Directory Service Changes audit on the DC, and that the DC logging 5136 is the one written through.'
}
else {
    Write-Host "PASS: all $($results.Count) assertions observed." -ForegroundColor Green
}

return $results
