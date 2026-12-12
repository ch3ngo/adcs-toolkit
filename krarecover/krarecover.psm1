#Requires -Version 5.1
<#
    krarecover: AD CS key archival automation (tool T8, hypothesis H12).

    Two halves of the Microsoft key recovery model:
      1. Retrieve  : certutil -getkey <RequestID> <blob>.p7
                     (requires Issue and Manage Certificates / CA officer role)
      2. Decrypt   : certutil -recoverkey <blob>.p7 <out>.pfx
                     (requires the KRA certificate and its private key)

    plus the audit halves: archived-request enumeration from the CA database
    and the CN=KRA container with its certificates and ACLs.

    Everything that shells out goes through Invoke-CertUtil, which the Pester
    suite mocks. Nothing here is lab-confirmed yet; see README.md for the
    UNVERIFIED list.
#>

Set-StrictMode -Version Latest

$script:CertUtilDefault = 'certutil'

# Columns used for certutil -view. Both the AD schema column name and the
# display name are accepted by certutil; the parser normalises either form.
$script:ArchivedKeyColumns = @(
    # Short (display-less) column names: certutil on Server 2022 rejects the
    # dotted schema spelling ("Request.RequestID") in -out with
    # 0x80070057 ERROR_INVALID_PARAMETER.
    'RequestId'
    'RequesterName'
    'CertificateTemplate'
    'SerialNumber'
    'KeyRecoveryHashes'
    'RawArchivedKey'
    'NotBefore'
    'NotAfter'
    'Disposition'
)

$script:ViewFieldAliases = @{
    RequestID  = @('Request ID', 'Issued Request ID', 'RequestID', 'Request.RequestID')
    Requester  = @('Requester Name', 'RequesterName', 'Requester', 'Request.RequesterName')
    Template   = @('Certificate Template', 'CertificateTemplate', 'Request.CertificateTemplate')
    Serial     = @('Serial Number', 'SerialNumber', 'Request.SerialNumber')
    NotBefore  = @('Not Before', 'NotBefore', 'Request.NotBefore')
    NotAfter   = @('Not After', 'NotAfter', 'Request.NotAfter')
    Disposition = @('Request Disposition', 'Disposition', 'Request.Disposition')
    KraHashes  = @('Key Recovery Agent Hashes', 'KeyRecoveryHashes', 'Request.KeyRecoveryHashes')
    ArchivedKey = @('Archived Key', 'RawArchivedKey', 'Request.RawArchivedKey')
}

function Invoke-CertUtil {
    <#
    .SYNOPSIS
        Runs certutil and returns exit code plus combined text output.
    .DESCRIPTION
        Single seam for every certutil call. Returns an object so callers can
        capture the exact failure text (the error strings are part of the
        deliverable) instead of relying on PowerShell error formatting.
    #>
    [CmdletBinding()]
    param(
        [string]$CertUtilPath = $script:CertUtilDefault,
        [string[]]$ArgumentList = @()
    )

    $result = [pscustomobject]@{
        ExitCode = -1
        Output   = ''
        Text     = ''
        Command  = ''
    }

    $quoted = foreach ($a in $ArgumentList) {
        if ($a -match '[\s"]') { '"' + ($a -replace '"', '\"') + '"' } else { $a }
    }
    $result.Command = "$CertUtilPath $($quoted -join ' ')"

    try {
        $lines = & $CertUtilPath @ArgumentList 2>&1 | ForEach-Object { "$_" }
        $result.ExitCode = $LASTEXITCODE
        $result.Output = ($lines -join [Environment]::NewLine)
        $result.Text = $result.Output
    }
    catch {
        # certutil missing, or the invocation itself failed. The message is
        # what the operator needs, not a PowerShell stack trace.
        $result.ExitCode = -1
        $result.Output = $_.Exception.Message
        $result.Text = $_.Exception.Message
    }

    return $result
}

function Get-PropertyValue {
    <#
    .SYNOPSIS
        Safe property read for objects that may come from JSON or AD.
    #>
    param($Object, [string]$Name, $Default = $null)

    if ($null -eq $Object) { return $Default }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $Default }
    if ($null -eq $prop.Value) { return $Default }
    return $prop.Value
}

function Get-NormalizedFieldName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return '' }
    return ($Name -replace '[^A-Za-z0-9]', '').ToLowerInvariant()
}

function ConvertFrom-CertutilView {
    <#
    .SYNOPSIS
        Parses the "Row N:" blocks printed by certutil -view into objects.
    .DESCRIPTION
        certutil -view prints one block per database row:

            Row 1:
              Request ID: 7
              Requester Name: LAB\alice
              Certificate Template: UserArchival
              Key Recovery Agent Hashes: 4e4b...

        Continuation lines (indented, no "name:" prefix) are appended to the
        previous field. Field names are kept as printed; read them with
        Get-ViewField so a display name and a schema name both resolve.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline = $true)]
        [AllowEmptyString()]
        [AllowNull()]
        [string]$Text
    )

    process {
        if ($null -eq $Text) { return }

        $rows = New-Object System.Collections.Generic.List[object]
        $current = $null
        $lastKey = $null

        foreach ($line in ($Text -split "`r?`n")) {
            if ($line -match '^\s*Row\s+(\d+)\s*:\s*$') {
                if ($null -ne $current) { $rows.Add($current) }
                $current = [ordered]@{ Row = [int]$Matches[1] }
                $lastKey = $null
                continue
            }

            if ($null -eq $current) { continue }
            if ([string]::IsNullOrWhiteSpace($line)) { continue }

            if ($line -match '^\s{1,6}([A-Za-z][A-Za-z0-9 .\-_/()]{0,60}?)\s*:\s?(.*)$') {
                $key = $Matches[1].Trim()
                $value = $Matches[2].Trim()
                if ($current.Contains($key)) {
                    $current[$key] = ($current[$key] + ' ' + $value).Trim()
                }
                else {
                    $current[$key] = $value
                }
                $lastKey = $key
            }
            elseif ($null -ne $lastKey) {
                $current[$lastKey] = ($current[$lastKey] + ' ' + $line.Trim()).Trim()
            }
        }

        if ($null -ne $current) { $rows.Add($current) }

        foreach ($row in $rows) { [pscustomobject]$row }
    }
}

function Get-ViewField {
    <#
    .SYNOPSIS
        Reads one field from a parsed certutil -view row by any of its aliases.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Row,
        [Parameter(Mandatory)][string[]]$Names
    )

    $lookup = @{}
    foreach ($prop in $Row.PSObject.Properties) {
        $lookup[(Get-NormalizedFieldName $prop.Name)] = $prop.Value
    }

    foreach ($name in $Names) {
        $key = Get-NormalizedFieldName $name
        if ($lookup.ContainsKey($key)) {
            $value = "$($lookup[$key])".Trim()
            if ($value.Length -gt 0) { return $value }
        }
    }
    return $null
}

function Get-CaRequestInfo {
    <#
    .SYNOPSIS
        Reads RequestID, Requester, Template, Serial for one CA database row.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][int]$RequestId,
        [string]$CertUtilPath = $script:CertUtilDefault,
        [string]$CaConfig
    )

    $arguments = @()
    if ($CaConfig) { $arguments += @('-config', $CaConfig) }
    $arguments += @('-view', '-silent', '-restrict', "RequestID=$RequestId", '-out',
        'RequestId,RequesterName,CertificateTemplate,SerialNumber')

    $result = Invoke-CertUtil -CertUtilPath $CertUtilPath -ArgumentList $arguments
    if ($result.ExitCode -ne 0) { return $null }

    $row = ConvertFrom-CertutilView -Text $result.Output | Select-Object -First 1
    if ($null -eq $row) { return $null }

    return [pscustomobject]@{
        RequestID = $RequestId
        Requester = Get-ViewField -Row $row -Names $script:ViewFieldAliases.Requester
        Template  = Get-ViewField -Row $row -Names $script:ViewFieldAliases.Template
        Serial    = Get-ViewField -Row $row -Names $script:ViewFieldAliases.Serial
    }
}

function Get-ArchivedKeyRequests {
    <#
    .SYNOPSIS
        Enumerates CA database rows that carry an archived private key.

    .DESCRIPTION
        Primary attempt uses a server-side restriction on the
        Request.KeyRecoveryHashes column. The exact restriction syntax for a
        string column is not documented for current certutil versions, so a
        failed or empty primary attempt falls back to an unrestricted -view
        and a local filter on the Key Recovery Agent Hashes column. That
        fallback is the reliable path; the restriction is the fast path.
    #>
    [CmdletBinding()]
    param(
        [string]$CertUtilPath = $script:CertUtilDefault,
        [string]$CaConfig,
        [string]$Filter = 'Request.KeyRecoveryHashes>0',
        [string[]]$Columns = $script:ArchivedKeyColumns,
        [switch]$NoServerSideFilter,
        [int]$MaxRows = 0
    )

    $base = @()
    if ($CaConfig) { $base += @('-config', $CaConfig) }
    $base += @('-view', '-silent')

    $attempts = New-Object System.Collections.Generic.List[object]

    if (-not $NoServerSideFilter -and $Filter) {
        $attempts.Add([pscustomobject]@{ Label = 'restricted'; Arguments = @($base + @('-restrict', $Filter, '-out', ($Columns -join ','))) })
    }
    $attempts.Add([pscustomobject]@{ Label = 'unrestricted'; Arguments = @($base + @('-out', ($Columns -join ','))) })

    $lastError = $null
    foreach ($attempt in $attempts) {
        $result = Invoke-CertUtil -CertUtilPath $CertUtilPath -ArgumentList $attempt.Arguments
        if ($result.ExitCode -ne 0) {
            $lastError = "certutil -view ($($attempt.Label)) exited $($result.ExitCode): $($result.Text)"
            continue
        }

        $rows = @(ConvertFrom-CertutilView -Text $result.Output)
        if ($rows.Count -eq 0) { continue }

        # If the archival column is absent, the restriction or the -out column
        # list was rejected by this certutil build. Only the unrestricted
        # attempt is worth trusting in that case.
        $first = $rows[0]
        $columnNames = @($first.PSObject.Properties.Name | ForEach-Object { Get-NormalizedFieldName $_ })
        $hasKraColumn = $columnNames -contains (Get-NormalizedFieldName 'Key Recovery Agent Hashes')
        $hasArchivedColumn = $columnNames -contains (Get-NormalizedFieldName 'Archived Key')

        if (-not $hasKraColumn -and -not $hasArchivedColumn -and $attempt.Label -eq 'restricted') {
            $lastError = 'restricted view returned rows without the archival columns; retrying unrestricted'
            continue
        }

        $out = New-Object System.Collections.Generic.List[object]
        foreach ($row in $rows) {
            $kraHashes = Get-ViewField -Row $row -Names $script:ViewFieldAliases.KraHashes
            $archived = Get-ViewField -Row $row -Names $script:ViewFieldAliases.ArchivedKey
            if ([string]::IsNullOrWhiteSpace($kraHashes) -and [string]::IsNullOrWhiteSpace($archived)) { continue }

            $idText = Get-ViewField -Row $row -Names $script:ViewFieldAliases.RequestID
            $requestId = 0
            [void][int]::TryParse($idText, [ref]$requestId)

            $out.Add([pscustomobject]@{
                    RequestID       = $requestId
                    Requester       = Get-ViewField -Row $row -Names $script:ViewFieldAliases.Requester
                    Template        = Get-ViewField -Row $row -Names $script:ViewFieldAliases.Template
                    Serial          = Get-ViewField -Row $row -Names $script:ViewFieldAliases.Serial
                    KeyRecoveryHashes = $kraHashes
                    ArchivedKey     = $archived
                    NotBefore       = Get-ViewField -Row $row -Names $script:ViewFieldAliases.NotBefore
                    NotAfter        = Get-ViewField -Row $row -Names $script:ViewFieldAliases.NotAfter
                    Disposition     = Get-ViewField -Row $row -Names $script:ViewFieldAliases.Disposition
                    View            = $attempt.Label
                })
        }

        if ($MaxRows -gt 0 -and $out.Count -gt $MaxRows) {
            return $out.ToArray() | Select-Object -First $MaxRows
        }

        return $out.ToArray()
    }

    if ($lastError) { Write-Warning $lastError }
    return @()
}

function Import-KraCertificate {
    <#
    .SYNOPSIS
        Imports a KRA PFX into Cert:\CurrentUser\My and reports whether it did.
    .DESCRIPTION
        Returns @{ Thumbprint; Imported; Subject; NotAfter }. Imported is false
        when an equivalent certificate with a private key was already present,
        so the caller only removes what it added.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [securestring]$Password
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "KRA PFX not found: $Path"
    }

    $plain = ''
    if ($null -ne $Password -and $Password.Length -gt 0) {
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
        try { $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
        finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    }

    $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable -bor
        [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::PersistKeySet
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($Path, $plain, $flags)
    if (-not $cert.HasPrivateKey) {
        throw "The PFX at $Path has no usable private key for the KRA certificate."
    }

    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'CurrentUser')
    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    try {
        $existing = $store.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint -and $_.HasPrivateKey } | Select-Object -First 1
        if ($null -ne $existing) {
            return [pscustomobject]@{
                Thumbprint = $existing.Thumbprint
                Imported   = $false
                Subject    = $existing.Subject
                NotAfter   = $existing.NotAfter
            }
        }

        $store.Add($cert)
        return [pscustomobject]@{
            Thumbprint = $cert.Thumbprint
            Imported   = $true
            Subject    = $cert.Subject
            NotAfter   = $cert.NotAfter
        }
    }
    finally {
        $store.Close()
    }
}

function Remove-KraCertificate {
    <#
    .SYNOPSIS
        Removes a KRA certificate (and its user-profile key) from CurrentUser\My.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Thumbprint
    )

    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'CurrentUser')
    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    try {
        $matches = @($store.Certificates | Where-Object { $_.Thumbprint -eq $Thumbprint })
        foreach ($cert in $matches) { $store.Remove($cert) }
        return $matches.Count
    }
    finally {
        $store.Close()
    }
}

function Get-ErrorText {
    <#
    .SYNOPSIS
        Flattens certutil output into one CSV-safe line.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Result,
        [int]$MaxLength = 500
    )

    $text = ''
    if ($null -ne $Result -and $null -ne $Result.PSObject.Properties['Text']) { $text = [string]$Result.Text }

    $lines = @($text -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_.Length -gt 0 })
    $flattened = ($lines -join ' | ')

    if ($flattened.Length -gt $MaxLength) {
        $flattened = $flattened.Substring(0, $MaxLength) + '...'
    }
    return $flattened
}

function Invoke-KraRecover {
    <#
    .SYNOPSIS
        Retrieves and decrypts archived private keys, one CSV row per request.

    .PARAMETER RequestId
        One or more CA database request IDs to recover.

    .PARAMETER All
        Recover every request returned by Get-ArchivedKeyRequests.

    .PARAMETER KraPfx
        KRA certificate PFX. Imported to CurrentUser\My for the run and
        removed afterwards unless it was already present.

    .PARAMETER KraPfxPassword
        Password for the KRA PFX.

    .PARAMETER KraThumbprint
        Thumbprint of an already-installed KRA certificate, used instead of
        importing a PFX.

    .PARAMETER OutPfxPassword
        Plain-text password for the recovered PFXs, passed to
        certutil -recoverkey -p. Omitted: certutil produces a PFX with an
        empty password (from docs, confirm in lab).

    .PARAMETER OutDir
        Directory for recovered PFX files and the CSV.

    .PARAMETER CsvPath
        CSV path. Defaults to <OutDir>\krarecover-<ddMMyyyy-HHmmss>.csv.
    #>
    [CmdletBinding(DefaultParameterSetName = 'ById')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'ById')]
        [int[]]$RequestId,

        [Parameter(Mandatory, ParameterSetName = 'All')]
        [switch]$All,

        [string]$KraPfx,
        [securestring]$KraPfxPassword,
        [string]$KraThumbprint,

        [Parameter(Mandatory)]
        [string]$OutDir,

        [string]$CsvPath,
        [string]$OutPfxPassword,
        [string]$CaConfig,
        [string]$CertUtilPath = $script:CertUtilDefault,

        [switch]$KeepBlobs,
        [switch]$PassThru
    )

    if (-not $KraPfx -and -not $KraThumbprint) {
        throw 'Provide -KraPfx (with -KraPfxPassword) or -KraThumbprint. Recovery needs a KRA certificate with its private key.'
    }

    if (-not (Test-Path -LiteralPath $OutDir)) {
        [void](New-Item -ItemType Directory -Path $OutDir -Force)
    }
    $OutDir = (Resolve-Path -LiteralPath $OutDir).Path

    if (-not $CsvPath) {
        $CsvPath = Join-Path $OutDir ('krarecover-{0}.csv' -f (Get-Date -Format 'ddMMyyyy-HHmmss'))
    }

    $work = Join-Path ([System.IO.Path]::GetTempPath()) ('krarecover-{0}' -f ([guid]::NewGuid().ToString('N').Substring(0, 8)))
    [void](New-Item -ItemType Directory -Path $work -Force)

    $requests = @()
    if ($PSCmdlet.ParameterSetName -eq 'All') {
        $requests = @(Get-ArchivedKeyRequests -CertUtilPath $CertUtilPath -CaConfig $CaConfig)
        if ($requests.Count -eq 0) {
            Write-Warning 'No archived-key requests found. Check the CA database restriction and the Key Recovery Agent Hashes column.'
        }
    }
    else {
        foreach ($id in $RequestId) {
            $info = Get-CaRequestInfo -RequestId $id -CertUtilPath $CertUtilPath -CaConfig $CaConfig
            if ($null -eq $info) {
                $info = [pscustomobject]@{ RequestID = $id; Requester = $null; Template = $null; Serial = $null }
            }
            $requests += $info
        }
    }

    $kra = $null
    $importedByUs = $false
    $rows = New-Object System.Collections.Generic.List[object]
    $tempFiles = New-Object System.Collections.Generic.List[string]

    try {
        if ($KraPfx) {
            $kra = Import-KraCertificate -Path $KraPfx -Password $KraPfxPassword
            $importedByUs = [bool]$kra.Imported
        }
        else {
            $kra = [pscustomobject]@{ Thumbprint = $KraThumbprint; Imported = $false; Subject = $null; NotAfter = $null }
        }

        foreach ($request in $requests) {
            $id = [int]$request.RequestID
            $row = [ordered]@{
                RequestID = $id
                Requester = $request.Requester
                Template  = $request.Template
                Serial    = $request.Serial
                Recovered = 'N'
                Error     = ''
            }

            $blob = Join-Path $work ("$id.p7")
            $pfx = Join-Path $OutDir ("$id.pfx")
            $tempFiles.Add($blob)

            $prefix = @()
            if ($CaConfig) { $prefix += @('-config', $CaConfig) }

            # certutil -getkey rejects a bare request ID on Server 2022
            # (0x80070103 ERROR_NO_MORE_ITEMS): the numeric token is read as a
            # serial-number prefix. The serial works, and the requester name
            # works. Try serial first, then requester, then the raw ID.
            $tokens = @()
            if ($request.Serial) { $tokens += [string]$request.Serial }
            if ($request.Requester) { $tokens += [string]$request.Requester }
            $tokens += "$id"
            $getResult = $null
            foreach ($token in ($tokens | Select-Object -Unique)) {
                $getResult = Invoke-CertUtil -CertUtilPath $CertUtilPath -ArgumentList (@($prefix) + @('-getkey', $token, $blob))
                if ($getResult.ExitCode -eq 0 -and (Test-Path -LiteralPath $blob)) { break }
            }
            if ($getResult.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $blob)) {
                $row.Error = 'getkey: ' + (Get-ErrorText -Result $getResult)
                if (-not $row.Error.Trim()) { $row.Error = "getkey: certutil exited $($getResult.ExitCode) and produced no blob" }
            }
            else {
                # certutil -recoverkey is a LOCAL operation on the retrieval
                # blob: it takes no -config option ("Unexpected -config option").
                $recoverArguments = @('-recoverkey', '-f')
                if ($OutPfxPassword) { $recoverArguments += @('-p', $OutPfxPassword) }
                $recoverArguments += @($blob, $pfx)

                $recoverResult = Invoke-CertUtil -CertUtilPath $CertUtilPath -ArgumentList $recoverArguments
                if ($recoverResult.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $pfx)) {
                    $row.Error = 'recoverkey: ' + (Get-ErrorText -Result $recoverResult)
                    if (-not $row.Error.Trim()) { $row.Error = "recoverkey: certutil exited $($recoverResult.ExitCode) and produced no PFX" }
                }
                else {
                    $row.Recovered = 'Y'
                }
            }

            $rows.Add([pscustomobject]$row)
        }
    }
    finally {
        if ($importedByUs -and $null -ne $kra) {
            [void](Remove-KraCertificate -Thumbprint $kra.Thumbprint)
        }
        if (-not $KeepBlobs) {
            foreach ($file in $tempFiles) {
                if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
            }
        }
        if (Test-Path -LiteralPath $work) {
            Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    if ($rows.Count -gt 0) {
        $rows | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8
    }
    else {
        Set-Content -LiteralPath $CsvPath -Encoding UTF8 -Value 'RequestID,Requester,Template,Serial,Recovered,Error'
    }

    $recovered = @($rows | Where-Object { $_.Recovered -eq 'Y' }).Count
    Write-Verbose ("Recovered {0} of {1} archived keys. CSV: {2}" -f $recovered, $rows.Count, $CsvPath)

    if ($PassThru) { return $rows }
    return [pscustomobject]@{
        Csv       = $CsvPath
        Total     = $rows.Count
        Recovered = $recovered
        Failed    = $rows.Count - $recovered
    }
}

function Get-AceRights {
    <#
    .SYNOPSIS
        Translates an access mask into the rights that matter for a PKI container.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][long]$Mask)

    $map = [ordered]@{
        GenericAll      = 0x10000000
        GenericWrite    = 0x40000000
        WriteDacl       = 0x00040000
        WriteOwner      = 0x00080000
        WriteProperty   = 0x00000020
        CreateChild     = 0x00000001
        DeleteChild     = 0x00000002
        Delete          = 0x00010000
        ExtendedRight   = 0x00000100
    }

    $rights = foreach ($name in $map.Keys) {
        if (($Mask -band $map[$name]) -ne 0) { $name }
    }
    return @($rights)
}

function Resolve-PrincipalName {
    <#
    .SYNOPSIS
        Turns a SID string into DOMAIN\name when possible, otherwise returns it.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Identity)

    if ($Identity -notmatch '^S-1-') { return $Identity }

    $wellKnown = @{
        'S-1-1-0'       = 'Everyone'
        'S-1-3-0'       = 'CREATOR OWNER'
        'S-1-5-9'       = 'NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS'
        'S-1-5-11'      = 'NT AUTHORITY\Authenticated Users'
        'S-1-5-18'      = 'NT AUTHORITY\SYSTEM'
        'S-1-5-19'      = 'NT AUTHORITY\LOCAL SERVICE'
        'S-1-5-20'      = 'NT AUTHORITY\NETWORK SERVICE'
        'S-1-5-32-544'  = 'BUILTIN\Administrators'
        'S-1-5-32-548'  = 'BUILTIN\Account Operators'
        'S-1-5-32-549'  = 'BUILTIN\Server Operators'
        'S-1-5-32-550'  = 'BUILTIN\Print Operators'
        'S-1-5-32-551'  = 'BUILTIN\Backup Operators'
    }
    if ($wellKnown.ContainsKey($Identity)) { return $wellKnown[$Identity] }
    try {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($Identity)
        return $sid.Translate([System.Security.Principal.NTAccount]).Value
    }
    catch {
        return $Identity
    }
}

function ConvertFrom-KraSidBytes {
    <#
    .SYNOPSIS
        Decodes one binary SID into its S-1-... string form.

    .DESCRIPTION
        Pure managed decoder. System.Security.Principal.SecurityIdentifier and
        the ACL APIs are Windows-only in current .NET, so the Linux test host
        cannot construct them; this keeps the SD parser testable there.
    #>
    param([byte[]]$Bytes, [int]$Offset)

    if ($null -eq $Bytes -or $Offset -lt 0 -or ($Offset + 8) -gt $Bytes.Length) {
        throw 'SID starts outside the security descriptor'
    }

    $revision = [int]$Bytes[$Offset]
    $count = [int]$Bytes[$Offset + 1]
    $length = 8 + (4 * $count)
    if (($Offset + $length) -gt $Bytes.Length) {
        throw 'SID extends past the end of the security descriptor'
    }

    [uint64]$authority = 0
    for ($i = 0; $i -lt 6; $i++) {
        $authority = ($authority -shl 8) -bor [uint64]$Bytes[$Offset + 2 + $i]
    }

    $parts = New-Object System.Collections.Generic.List[string]
    $parts.Add(('S-{0}-{1}' -f $revision, $authority))
    for ($i = 0; $i -lt $count; $i++) {
        $sub = [uint32][BitConverter]::ToUInt32($Bytes, $Offset + 8 + (4 * $i))
        $parts.Add([string]$sub)
    }

    return [pscustomobject]@{ Value = ($parts -join '-'); Length = $length }
}

function ConvertFrom-KraSecurityDescriptorBytes {
    <#
    .SYNOPSIS
        Parses a self-relative security descriptor without the Windows ACL APIs.

    .DESCRIPTION
        Fallback used when ActiveDirectorySecurity and CommonSecurityDescriptor
        are unavailable (Linux) or reject the blob. Reads the DACL ACEs from
        the documented binary layout (MS-DTYP 2.4.6): header, ACL header, then
        ACE = type, flags, size, mask, SID (object ACEs add GUIDs before the
        SID). A null DACL is surfaced as an Everyone GenericAll ACE rather
        than as an empty list, because the latter would read as "clean".
    #>
    param([byte[]]$BinaryForm)

    if ($null -eq $BinaryForm -or $BinaryForm.Length -lt 20) {
        throw 'security descriptor is shorter than its 20-byte header'
    }
    $revision = [int]$BinaryForm[0]
    if ($revision -ne 1) { throw "unsupported security descriptor revision $revision" }

    $control = [int][BitConverter]::ToUInt16($BinaryForm, 2)
    if (($control -band 0x8000) -eq 0) { throw 'security descriptor is not self-relative' }

    $daclOffset = [int][BitConverter]::ToInt32($BinaryForm, 16)
    if ($daclOffset -eq 0) {
        if (($control -band 0x0004) -ne 0) {
            return @([pscustomobject]@{
                    principal = 'S-1-1-0'
                    mask      = [long]0x10000000
                    aceType   = 'AccessAllowed'
                    inherited = $false
                })
        }
        return @()
    }
    if (($daclOffset + 8) -gt $BinaryForm.Length) {
        throw "DACL offset $daclOffset is outside the security descriptor"
    }

    $aclRevision = [int]$BinaryForm[$daclOffset]
    if ($aclRevision -ne 2 -and $aclRevision -ne 4) { throw "unsupported ACL revision $aclRevision" }
    $aclSize = [int][BitConverter]::ToUInt16($BinaryForm, $daclOffset + 2)
    $aceCount = [int][BitConverter]::ToUInt16($BinaryForm, $daclOffset + 4)
    if ($aclSize -lt 8 -or (($daclOffset + $aclSize) -gt $BinaryForm.Length)) {
        throw 'ACL size is outside the security descriptor'
    }

    $position = $daclOffset + 8
    $aces = @()
    for ($i = 0; $i -lt $aceCount; $i++) {
        if (($position + 8) -gt ($daclOffset + $aclSize)) { throw "ACE $i starts past the end of the DACL" }

        $aceType = [int]$BinaryForm[$position]
        $aceFlags = [int]$BinaryForm[$position + 1]
        $aceSize = [int][BitConverter]::ToUInt16($BinaryForm, $position + 2)
        if ($aceSize -lt 8 -or (($position + $aceSize) -gt ($daclOffset + $aclSize))) {
            throw "ACE $i size $aceSize is outside the DACL"
        }
        $mask = [long][BitConverter]::ToUInt32($BinaryForm, $position + 4)

        $aceClass = switch ($aceType) {
            0x00 { 'AccessAllowed' }
            0x01 { 'AccessDenied' }
            0x02 { 'SystemAudit' }
            0x03 { 'SystemAlarm' }
            0x05 { 'AccessAllowed' }
            0x06 { 'AccessDenied' }
            0x07 { 'SystemAudit' }
            0x08 { 'SystemAlarm' }
            default { 'Unknown' }
        }

        $sidOffset = $position + 8
        if ($aceType -in @(0x05, 0x06, 0x07, 0x08)) {
            if (($position + 12) -gt ($position + $aceSize)) { throw "object ACE $i is truncated" }
            $objectFlags = [int][BitConverter]::ToUInt32($BinaryForm, $position + 8)
            $sidOffset = $position + 12
            if (($objectFlags -band 0x1) -ne 0) { $sidOffset += 16 }
            if (($objectFlags -band 0x2) -ne 0) { $sidOffset += 16 }
            if ($sidOffset -gt ($position + $aceSize)) { throw "object ACE $i SID is outside the ACE" }
        }

        $sid = ConvertFrom-KraSidBytes -Bytes $BinaryForm -Offset $sidOffset
        $aces += [pscustomobject]@{
                principal = $sid.Value
                mask      = $mask
                aceType   = $aceClass
                inherited = (($aceFlags -band 0x10) -ne 0)
            }
        $position += $aceSize
    }

    return @($aces)
}

function ConvertFrom-KraSecurityDescriptor {
    <#
    .SYNOPSIS
        Converts a binary security descriptor into ACE records plus a status.

    .DESCRIPTION
        Prefers System.DirectoryServices.ActiveDirectorySecurity with
        SetSecurityDescriptorBinaryForm (the AD-native path on Windows), then
        CommonSecurityDescriptor, then the managed binary parser. The status is
        Parsed, Unreadable or Error; an Error never collapses into an empty ACE
        list that could be mistaken for a clean object.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][byte[]]$BinaryForm)

    $nativeErrors = New-Object System.Collections.Generic.List[string]

    $adType = 'System.DirectoryServices.ActiveDirectorySecurity' -as [type]
    if ($adType) {
        try {
            $sd = New-Object System.DirectoryServices.ActiveDirectorySecurity
            $sd.SetSecurityDescriptorBinaryForm($BinaryForm)
            $rules = $sd.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
            $aces = foreach ($rule in $rules) {
                $rawType = $rule.AccessControlType.ToString()
                [pscustomobject]@{
                    principal = $rule.IdentityReference.Value
                    mask      = [long][uint32]$rule.ActiveDirectoryRights
                    aceType   = if ($rawType -match 'Deny') { 'AccessDenied' } else { 'AccessAllowed' }
                    inherited = [bool]$rule.IsInherited
                }
            }
            return [pscustomobject]@{ Status = 'Parsed'; Aces = @($aces); Error = $null; Parser = 'ActiveDirectorySecurity' }
        }
        catch { $nativeErrors.Add("ActiveDirectorySecurity: $($_.Exception.Message)") }
    }

    $commonType = 'System.Security.AccessControl.CommonSecurityDescriptor' -as [type]
    if ($commonType) {
        try {
            $sd = New-Object System.Security.AccessControl.CommonSecurityDescriptor($true, $false, $BinaryForm, 0)
            $aces = foreach ($ace in @($sd.DiscretionaryAcl)) {
                if ($null -eq $ace -or $ace -isnot [System.Security.AccessControl.KnownAce]) { continue }
                $rawType = $ace.AceType.ToString()
                [pscustomobject]@{
                    principal = $ace.SecurityIdentifier.Value
                    mask      = [long][uint32]$ace.AccessMask
                    aceType   = if ($rawType -match 'Deny') { 'AccessDenied' } else { 'AccessAllowed' }
                    inherited = [bool]$ace.IsInherited
                }
            }
            return [pscustomobject]@{ Status = 'Parsed'; Aces = @($aces); Error = $null; Parser = 'CommonSecurityDescriptor' }
        }
        catch { $nativeErrors.Add("CommonSecurityDescriptor: $($_.Exception.Message)") }
    }

    try {
        $aces = @(ConvertFrom-KraSecurityDescriptorBytes -BinaryForm $BinaryForm)
        return [pscustomobject]@{ Status = 'Parsed'; Aces = $aces; Error = $null; Parser = 'ManagedBinary' }
    }
    catch {
        $detail = (@($nativeErrors) + "ManagedBinary: $($_.Exception.Message)") -join '; '
        return [pscustomobject]@{ Status = 'Error'; Aces = @(); Error = $detail; Parser = 'None' }
    }
}

function Get-KraSecurityDescriptorBinaryForm {
    <#
    .SYNOPSIS
        Returns the nTSecurityDescriptor of an AD object as bytes.

    .DESCRIPTION
        DirectoryEntry often projects nTSecurityDescriptor as a
        System.__ComObject (an IADsSecurityDescriptor), which cannot be cast to
        byte[]; that is the failure the first live run hit. Tries, in order:
        DirectoryEntry.ObjectSecurity, the property cache (byte[] or SDDL), and
        a base-scope DirectorySearcher with the SD flags control that requests
        owner, group and DACL. Throws UnauthorizedAccessException when nothing
        readable was returned.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Entry)

    $lastError = $null

    try {
        $objectSecurity = $Entry.ObjectSecurity
        if ($null -ne $objectSecurity) {
            $bytes = $objectSecurity.GetSecurityDescriptorBinaryForm()
            if ($bytes -and $bytes.Length -gt 0) { return , ([byte[]]$bytes) }
        }
    }
    catch { $lastError = $_.Exception.Message }

    try {
        if ($Entry.Properties.Contains('nTSecurityDescriptor')) {
            $value = $Entry.Properties['nTSecurityDescriptor'].Value
            if ($value -is [byte[]] -and $value.Length -gt 0) { return , ([byte[]]$value) }
            if ($value -is [string] -and $value.Length -gt 0) {
                $adType = 'System.DirectoryServices.ActiveDirectorySecurity' -as [type]
                if ($adType) {
                    $sd = New-Object System.DirectoryServices.ActiveDirectorySecurity
                    $sd.SetSecurityDescriptorSddlForm($value)
                    return , ([byte[]]$sd.GetSecurityDescriptorBinaryForm())
                }
            }
            if ($null -ne $value) {
                $lastError = "nTSecurityDescriptor projected as $($value.GetType().FullName), not a byte array"
            }
        }
    }
    catch { $lastError = $_.Exception.Message }

    try {
        $searcher = New-Object System.DirectoryServices.DirectorySearcher($Entry)
        $searcher.SearchScope = [System.DirectoryServices.SearchScope]::Base
        $searcher.Filter = '(objectClass=*)'
        $searcher.PropertiesToLoad.Clear()
        [void]$searcher.PropertiesToLoad.Add('nTSecurityDescriptor')
        $searcher.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Owner -bor
            [System.DirectoryServices.SecurityMasks]::Group -bor
            [System.DirectoryServices.SecurityMasks]::Dacl
        $result = $searcher.FindOne()
        if ($result) {
            $property = $result.Properties['nTSecurityDescriptor']
            if ($property -and $property.Count -gt 0) {
                $candidate = $property[0]
                if ($candidate -is [byte[]] -and $candidate.Length -gt 0) { return , ([byte[]]$candidate) }
            }
        }
    }
    catch { $lastError = $_.Exception.Message }

    $message = if ($lastError) { $lastError } else { 'nTSecurityDescriptor was not returned (no ReadControl permission or no SD flags support)' }
    throw [System.UnauthorizedAccessException]::new($message)
}

function ConvertTo-KraContainerReport {
    <#
    .SYNOPSIS
        Builds the KRA container audit report from plain objects.

    .DESCRIPTION
        Pure function so it can run off a JSON dump on any platform. Input is
        the shape produced by Get-KraContainer -FromJson:
        { container, objects: [ { cn, objectClass[], certificates[], aces[] } ] }
        where each ace is { principal, mask, aceType, inherited }.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Objects,
        [string[]]$DefaultPrincipal = @(),
        [string]$Domain
    )

    $defaults = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in @('NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators', 'BUILTIN\Enterprise Admins')) { [void]$defaults.Add($p) }
    if ($Domain) {
        foreach ($p in @('Domain Admins', 'Enterprise Admins', 'Domain Controllers')) {
            [void]$defaults.Add("$Domain\$p")
        }
    }
    foreach ($p in $DefaultPrincipal) { [void]$defaults.Add($p) }

    $objectsOut = foreach ($obj in $Objects) {
        $status = [string](Get-PropertyValue -Object $obj -Name 'securityStatus' -Default 'Parsed')
        if ($status -notin @('Parsed', 'Unreadable', 'Error')) { $status = 'Error' }
        $securityError = Get-PropertyValue -Object $obj -Name 'securityError'

        $certificates = foreach ($cert in @(Get-PropertyValue -Object $obj -Name 'certificates' -Default @())) {
            if ($null -eq $cert) { continue }
            $notAfter = Get-PropertyValue -Object $cert -Name 'notAfter'
            [pscustomobject]@{
                Subject   = Get-PropertyValue -Object $cert -Name 'subject'
                Thumbprint = Get-PropertyValue -Object $cert -Name 'thumbprint'
                NotBefore = Get-PropertyValue -Object $cert -Name 'notBefore'
                NotAfter  = $notAfter
                Expired   = if ($notAfter) { ([datetime]$notAfter).ToUniversalTime() -lt [datetime]::UtcNow } else { $null }
            }
        }

        # An unreadable or errored descriptor has no ACEs to judge. Keep the
        # status on the object and leave Suspicious false only because nothing
        # was checked; Clean/AuditStatus at report level carry that distinction.
        $suspicious = if ($status -eq 'Parsed') {
            foreach ($ace in @(Get-PropertyValue -Object $obj -Name 'aces' -Default @())) {
                if ($null -eq $ace) { continue }
                $mask = [long](Get-PropertyValue -Object $ace -Name 'mask' -Default 0)
                $rights = @(Get-AceRights -Mask $mask)
                $writeRights = @($rights | Where-Object { $_ -in @('GenericAll', 'GenericWrite', 'WriteDacl', 'WriteOwner', 'WriteProperty', 'CreateChild', 'DeleteChild') })
                if ($writeRights.Count -eq 0) { continue }

                $aceType = [string](Get-PropertyValue -Object $ace -Name 'aceType' -Default '')
                if ($aceType -and $aceType -notmatch 'Allow') { continue }

                $principal = Resolve-PrincipalName -Identity ([string](Get-PropertyValue -Object $ace -Name 'principal' -Default ''))
                if ($defaults.Contains($principal)) { continue }

                # Domain-relative tier-zero groups: the NetBIOS name in an ACE
                # (LAB\Domain Admins) and the DNS name in a DN (DC=lab,DC=local)
                # never match textually, so match the account name part.
                $isDefaultPattern = $principal -match '^(?:[^\\]+\\)?(Domain Admins|Enterprise Admins|Domain Controllers|Administrators|SYSTEM|Enterprise Domain Controllers)$'
                if ($isDefaultPattern) { continue }

                [pscustomobject]@{
                    Principal = $principal
                    Rights    = $writeRights
                    Mask      = ('0x{0:X8}' -f $mask)
                    Inherited = [bool](Get-PropertyValue -Object $ace -Name 'inherited' -Default $false)
                    AceType   = $aceType
                }
            }
        }
        else { @() }

        [pscustomobject]@{
            Object        = Get-PropertyValue -Object $obj -Name 'cn'
            ObjectClass   = (@(Get-PropertyValue -Object $obj -Name 'objectClass' -Default @())) -join ','
            Status        = $status
            SecurityError = $securityError
            Certificates  = @($certificates | Where-Object { $null -ne $_ })
            WriteAces     = @($suspicious | Where-Object { $null -ne $_ })
            Suspicious    = @($suspicious | Where-Object { $null -ne $_ }).Count -gt 0
        }
    }

    $objectsOut = @($objectsOut)
    $parsedCount = @($objectsOut | Where-Object { $_.Status -eq 'Parsed' }).Count
    $unreadableCount = @($objectsOut | Where-Object { $_.Status -eq 'Unreadable' }).Count
    $errorCount = @($objectsOut | Where-Object { $_.Status -eq 'Error' }).Count
    $unparsedCount = $unreadableCount + $errorCount
    $suspiciousCount = @($objectsOut | Where-Object { $_.Suspicious }).Count

    return [pscustomobject]@{
        Objects          = $objectsOut
        ObjectCount      = $objectsOut.Count
        CertificateCount = @($objectsOut | ForEach-Object { $_.Certificates }).Count
        SuspiciousCount  = $suspiciousCount
        ParsedCount      = $parsedCount
        UnreadableCount  = $unreadableCount
        ErrorCount       = $errorCount
        UnparsedCount    = $unparsedCount
        AuditStatus      = if ($unparsedCount -eq 0) { 'Complete' } else { 'Incomplete' }
        AuditComplete    = ($unparsedCount -eq 0)
        Verdict          = if ($unparsedCount -gt 0) { 'Incomplete' } elseif ($suspiciousCount -gt 0) { 'Suspicious' } else { 'Clean' }
        Clean            = (($unparsedCount -eq 0) -and ($suspiciousCount -eq 0))
    }
}

function Get-KraContainer {
    <#
    .SYNOPSIS
        Enumerates CN=KRA with each object's certificates and write ACEs.

    .DESCRIPTION
        Live mode reads AD over LDAP (Windows or any host with System.DirectoryServices).
        -FromJson reads a dump produced elsewhere, which is how the parser is
        tested on Linux. The KRA container holds the certificates that the CA
        wraps archived keys to: an ACE that lets a non-default principal write
        there is the ESC5 sub-case in H12.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Live')]
    param(
        [Parameter(ParameterSetName = 'Live')]
        [string]$Server,

        [Parameter(ParameterSetName = 'Live')]
        [System.Management.Automation.PSCredential]$Credential,

        [Parameter(ParameterSetName = 'Live')]
        [string]$ForestDn,

        [Parameter(Mandatory, ParameterSetName = 'Json')]
        [string]$FromJson,

        [string[]]$DefaultPrincipal = @(),

        [string]$Baseline,

        [string]$SaveBaseline,

        # Throw instead of returning a report when any object's security
        # descriptor could not be read or parsed. Use it in unattended runs so
        # "SuspiciousCount 0" can never be mistaken for a clean audit.
        [switch]$Strict
    )

    $containerDn = $null
    $objects = @()

    if ($PSCmdlet.ParameterSetName -eq 'Json') {
        $doc = Get-Content -LiteralPath $FromJson -Raw | ConvertFrom-Json
        $containerDn = $doc.container
        $objects = @($doc.objects)
    }
    else {
        if (-not $ForestDn) {
            $rootDse = if ($Server) { New-Object System.DirectoryServices.DirectoryEntry("LDAP://$Server/RootDSE") }
            else { New-Object System.DirectoryServices.DirectoryEntry('LDAP://RootDSE') }
            $ForestDn = $rootDse.Properties['configurationNamingContext'].Value
            if (-not $ForestDn) {
                # A credentialless bind on a member server can return an empty
                # RootDSE (local token, no domain context). Fail loudly instead
                # of auditing an empty container: the caller should pass
                # -Server and run as a domain account.
                throw 'Could not read configurationNamingContext from RootDSE. Run as a domain account and/or pass -Server <dc>.'
            }
        }

        $containerDn = "CN=KRA,CN=Public Key Services,CN=Services,$ForestDn"
        $path = if ($Server) { "LDAP://$Server/$containerDn" } else { "LDAP://$containerDn" }

        if ($Credential) {
            $entry = New-Object System.DirectoryServices.DirectoryEntry($path, $Credential.UserName, $Credential.GetNetworkCredential().Password)
        }
        else {
            $entry = New-Object System.DirectoryServices.DirectoryEntry($path)
        }

        foreach ($child in $entry.Children) {
            $certs = @()
            foreach ($attribute in @('userCertificate', 'cACertificate', 'userSMIMECertificate')) {
                if ($child.Properties.Contains($attribute)) {
                    foreach ($blob in $child.Properties[$attribute]) {
                        if ($null -eq $blob) { continue }
                        try {
                            $x509 = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, ([byte[]]$blob))
                            $certs += [pscustomobject]@{
                                subject    = $x509.Subject
                                thumbprint = $x509.Thumbprint
                                notBefore  = $x509.NotBefore.ToUniversalTime().ToString('o')
                                notAfter   = $x509.NotAfter.ToUniversalTime().ToString('o')
                            }
                        }
                        catch { continue }
                    }
                }
            }

            $aces = @()
            $securityStatus = 'Parsed'
            $securityError = $null
            try {
                $binaryForm = Get-KraSecurityDescriptorBinaryForm -Entry $child
                $parsed = ConvertFrom-KraSecurityDescriptor -BinaryForm $binaryForm
                $aces = @($parsed.Aces)
                $securityStatus = $parsed.Status
                if ($parsed.Status -ne 'Parsed') { $securityError = $parsed.Error }
            }
            catch {
                $isAccessDenied = ($_.Exception -is [System.UnauthorizedAccessException]) -or
                    ($_.Exception.Message -match 'access is denied|0x80070005|not granted')
                $securityStatus = if ($isAccessDenied) { 'Unreadable' } else { 'Error' }
                $securityError = $_.Exception.Message
            }

            if ($securityStatus -ne 'Parsed') {
                Write-Warning ("{0}: security descriptor {1} ({2}). Write ACEs were NOT checked." -f `
                        $child.Properties['cn'].Value, $securityStatus.ToLowerInvariant(), $securityError)
            }

            $objects += [pscustomobject]@{
                cn             = "$($child.Properties['cn'].Value)"
                objectClass    = @($child.Properties['objectClass'].Value)
                certificates   = @($certs)
                aces           = @($aces)
                securityStatus = $securityStatus
                securityError  = $securityError
            }
        }
    }

    $domain = $null
    if ($containerDn -match 'DC=([^,]+),DC=([^,]+)') {
        $domain = ('{0}.{1}' -f $Matches[1], $Matches[2]).ToUpperInvariant()
    }

    $report = ConvertTo-KraContainerReport -Objects $objects -DefaultPrincipal $DefaultPrincipal -Domain $domain
    $report | Add-Member -NotePropertyName ContainerDn -NotePropertyValue $containerDn -Force

    if (-not $report.AuditComplete) {
        $unchecked = @($report.Objects | Where-Object { $_.Status -ne 'Parsed' } |
                ForEach-Object { '{0} [{1}]' -f $_.Object, $_.Status })
        $message = 'KRA container audit incomplete: {0} of {1} object(s) were not checked ({2}). SuspiciousCount {3} is NOT a clean result.' -f `
            $unchecked.Count, $report.ObjectCount, ($unchecked -join ', '), $report.SuspiciousCount
        if ($Strict) { throw $message }
        Write-Warning $message
    }

    if ($SaveBaseline) {
        $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $SaveBaseline -Encoding UTF8
    }

    if ($Baseline) {
        $previous = Get-Content -LiteralPath $Baseline -Raw | ConvertFrom-Json
        $report | Add-Member -NotePropertyName Diff -NotePropertyValue (Compare-KraBaseline -Current $report -Previous $previous) -Force
    }

    return $report
}

function Compare-KraBaseline {
    <#
    .SYNOPSIS
        Diffs a KRA container report against a saved baseline.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Current,
        [Parameter(Mandatory)]$Previous
    )

    $currentObjects = @(Get-PropertyValue -Object $Current -Name 'Objects' -Default @())
    $previousObjects = @(Get-PropertyValue -Object $Previous -Name 'Objects' -Default @())

    $currentNames = @($currentObjects | ForEach-Object { Get-PropertyValue -Object $_ -Name 'Object' })
    $previousNames = @($previousObjects | ForEach-Object { Get-PropertyValue -Object $_ -Name 'Object' })

    $addedObjects = @($currentNames | Where-Object { $_ -notin $previousNames })
    $removedObjects = @($previousNames | Where-Object { $_ -notin $currentNames })

    $previousThumbprints = @($previousObjects | ForEach-Object { @(Get-PropertyValue -Object $_ -Name 'Certificates' -Default @()) } | ForEach-Object { Get-PropertyValue -Object $_ -Name 'Thumbprint' })
    $addedCerts = @(
        $currentObjects | ForEach-Object {
            $owner = Get-PropertyValue -Object $_ -Name 'Object'
            @(Get-PropertyValue -Object $_ -Name 'Certificates' -Default @()) | Where-Object { (Get-PropertyValue -Object $_ -Name 'Thumbprint') -notin $previousThumbprints } | ForEach-Object {
                [pscustomobject]@{
                    Object     = $owner
                    Thumbprint = Get-PropertyValue -Object $_ -Name 'Thumbprint'
                    Subject    = Get-PropertyValue -Object $_ -Name 'Subject'
                    NotAfter   = Get-PropertyValue -Object $_ -Name 'NotAfter'
                }
            }
        }
    )

    $previousAces = @($previousObjects | ForEach-Object { @(Get-PropertyValue -Object $_ -Name 'WriteAces' -Default @()) } | ForEach-Object { "$(Get-PropertyValue -Object $_ -Name 'Principal')|$(Get-PropertyValue -Object $_ -Name 'Mask')" })
    $addedAces = @(
        $currentObjects | ForEach-Object {
            $owner = Get-PropertyValue -Object $_ -Name 'Object'
            @(Get-PropertyValue -Object $_ -Name 'WriteAces' -Default @()) | Where-Object { "$(Get-PropertyValue -Object $_ -Name 'Principal')|$(Get-PropertyValue -Object $_ -Name 'Mask')" -notin $previousAces } | ForEach-Object {
                [pscustomobject]@{
                    Object    = $owner
                    Principal = Get-PropertyValue -Object $_ -Name 'Principal'
                    Rights    = ((@(Get-PropertyValue -Object $_ -Name 'Rights' -Default @())) -join ',')
                    Mask      = Get-PropertyValue -Object $_ -Name 'Mask'
                }
            }
        }
    )

    return [pscustomobject]@{
        AddedObjects   = $addedObjects
        RemovedObjects = $removedObjects
        AddedCerts     = $addedCerts
        AddedWriteAces = $addedAces
        Changed        = ($addedObjects.Count + $removedObjects.Count + $addedCerts.Count + $addedAces.Count) -gt 0
    }
}

Export-ModuleMember -Function @(
    'Invoke-KraRecover'
    'Get-ArchivedKeyRequests'
    'Get-KraContainer'
    'Get-CaRequestInfo'
    'ConvertFrom-CertutilView'
    'Get-ViewField'
    'Get-AceRights'
    'ConvertTo-KraContainerReport'
    'Compare-KraBaseline'
    'Import-KraCertificate'
    'Remove-KraCertificate'
)
