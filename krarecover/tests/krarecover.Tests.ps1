#Requires -Version 5.1
<#
    Pester 5 suite for krarecover.

    Runs on Linux with portable pwsh: every certutil call is mocked, so the
    CSV contract, the error capture and the KRA container report are tested
    without a CA. The live lab run is LAB-CHECKLIST.md.
#>

BeforeAll {
    $modulePath = Join-Path (Split-Path -Parent $PSScriptRoot) 'krarecover.psd1'
    Import-Module $modulePath -Force

    $script:fixtures = Join-Path $PSScriptRoot 'fixtures'
    $script:viewFixture = Get-Content -LiteralPath (Join-Path $fixtures 'certutil-view-archived.txt') -Raw
    $script:containerFixture = Join-Path $fixtures 'kra-container.json'

    # --- Binary SD fixtures -------------------------------------------------
    # Linux pwsh cannot construct SecurityIdentifier, RawSecurityDescriptor or
    # CommonAce (the ACL APIs are Windows-only in current .NET), so the fixture
    # descriptors are encoded from a small SDDL subset here. Only the DACL ACE
    # list is used; owner/group are left empty. The result is the self-relative
    # layout the module's managed parser reads.
    function New-TestSidBytes {
        param([string]$Sid)

        # SDDL well-known aliases used by the fixtures.
        $aliases = @{
            SY = 'S-1-5-18'
            BA = 'S-1-5-32-544'
            BU = 'S-1-5-32-545'
            WD = 'S-1-1-0'
            AU = 'S-1-5-11'
            CO = 'S-1-3-0'
        }
        if ($aliases.ContainsKey($Sid)) { $Sid = $aliases[$Sid] }

        $parts = $Sid -split '-'
        if ($parts[0] -ne 'S' -or $parts.Count -lt 3) { throw "not a SID: $Sid" }

        $subs = @()
        for ($i = 3; $i -lt $parts.Count; $i++) { $subs += [uint32]$parts[$i] }
        [uint64]$authority = [uint64]$parts[2]

        $bytes = New-Object System.Collections.Generic.List[byte]
        $bytes.Add([byte]$parts[1])
        $bytes.Add([byte]$subs.Count)
        for ($shift = 40; $shift -ge 0; $shift -= 8) {
            $bytes.Add([byte](($authority -shr $shift) -band 0xFF))
        }
        foreach ($sub in $subs) {
            foreach ($b in [BitConverter]::GetBytes([uint32]$sub)) { $bytes.Add($b) }
        }
        return , ([byte[]]$bytes.ToArray())
    }

    function ConvertFrom-TestSddlRights {
        param([string]$Rights)
        $map = @{
            GA = 0x10000000; GR = 0x80000000; GW = 0x40000000
            SD = 0x00010000; WD = 0x00040000; WO = 0x00080000; RC = 0x00020000
            RP = 0x00000010; WP = 0x00000020; LO = 0x00000080
            CC = 0x00000001; DC = 0x00000002; LC = 0x00000004; SW = 0x00000008
            DT = 0x00000040; CR = 0x00000100
            FA = 0x001F01FF; FR = 0x00120089; FW = 0x00120116; FX = 0x001200A0
        }
        [long]$mask = 0
        for ($i = 0; ($i + 1) -lt $Rights.Length; $i += 2) {
            $token = $Rights.Substring($i, 2).ToUpperInvariant()
            if (-not $map.ContainsKey($token)) { throw "unknown SDDL right token: $token" }
            $mask = $mask -bor [long]$map[$token]
        }
        return [long]$mask
    }

    function New-TestAceBytes {
        param([string]$Type, [long]$Mask, [string]$Sid)
        $sidBytes = New-TestSidBytes -Sid $Sid
        $size = 8 + $sidBytes.Length
        $aceType = if ($Type -eq 'D') { [byte]1 } else { [byte]0 }

        $bytes = New-Object System.Collections.Generic.List[byte]
        $bytes.Add($aceType)
        $bytes.Add([byte]0)
        foreach ($b in [BitConverter]::GetBytes([uint16]$size)) { $bytes.Add($b) }
        foreach ($b in [BitConverter]::GetBytes([uint32]$Mask)) { $bytes.Add($b) }
        foreach ($b in $sidBytes) { $bytes.Add($b) }
        return , ([byte[]]$bytes.ToArray())
    }

    function New-TestSecurityDescriptorBytes {
        param([string]$Dacl)

        $aceList = New-Object System.Collections.Generic.List[byte[]]
        $pattern = '\((?<type>[AD]);(?<flags>[^;]*);(?<rights>[^;]*);[^;]*;[^;]*;(?<sid>[^)]+)\)'
        foreach ($match in [regex]::Matches($Dacl, $pattern)) {
            $mask = ConvertFrom-TestSddlRights -Rights $match.Groups['rights'].Value
            $aceList.Add((New-TestAceBytes -Type $match.Groups['type'].Value -Mask $mask -Sid $match.Groups['sid'].Value))
        }

        $daclSize = 8
        foreach ($ace in $aceList) { $daclSize += $ace.Length }

        $bytes = New-Object System.Collections.Generic.List[byte]
        $bytes.Add([byte]1)                                         # SD revision
        $bytes.Add([byte]0)                                         # sbz1
        foreach ($b in [BitConverter]::GetBytes([uint16]0x8004)) { $bytes.Add($b) }   # self-relative + DACL present
        foreach ($offset in @(0, 0, 0, 20)) {                       # owner, group, sacl, dacl
            foreach ($b in [BitConverter]::GetBytes([int]$offset)) { $bytes.Add($b) }
        }
        $bytes.Add([byte]2)                                         # ACL revision
        $bytes.Add([byte]0)                                         # sbz1
        foreach ($b in [BitConverter]::GetBytes([uint16]$daclSize)) { $bytes.Add($b) }
        foreach ($b in [BitConverter]::GetBytes([uint16]$aceList.Count)) { $bytes.Add($b) }
        foreach ($b in [BitConverter]::GetBytes([uint16]0)) { $bytes.Add($b) }
        foreach ($ace in $aceList) {
            foreach ($b in $ace) { $bytes.Add($b) }
        }
        return , ([byte[]]$bytes.ToArray())
    }
}

AfterAll {
    Remove-Module krarecover -Force -ErrorAction SilentlyContinue
}

Describe 'ConvertFrom-CertutilView' {
    It 'parses one object per Row block' {
        InModuleScope krarecover -Parameters @{ Text = $script:viewFixture } {
            param($Text)
            $rows = @(ConvertFrom-CertutilView -Text $Text)
            $rows.Count | Should -Be 3
            $rows[0].Row | Should -Be 1
            (Get-ViewField -Row $rows[0] -Names @('Request ID')) | Should -Be '7'
            (Get-ViewField -Row $rows[0] -Names @('Certificate Template')) | Should -Be 'UserArchival'
        }
    }

    It 'appends continuation lines to the previous field' {
        InModuleScope krarecover {
            $text = @"
Row 1:
  Request ID: 42
  Serial Number: 6100000000
    1122334455
  Requester Name: LAB\alice

"@
            $row = ConvertFrom-CertutilView -Text $text | Select-Object -First 1
            (Get-ViewField -Row $row -Names @('Serial Number')) | Should -Be '6100000000 1122334455'
        }
    }

    It 'returns nothing for text without Row blocks' {
        InModuleScope krarecover {
            @(ConvertFrom-CertutilView -Text 'CertUtil: -view command FAILED: 0x80070005').Count | Should -Be 0
        }
    }
}

Describe 'Get-ArchivedKeyRequests' {
    It 'keeps only rows with an archived key and asks for the restriction first' {
        InModuleScope krarecover -Parameters @{ Text = $script:viewFixture } {
            param($Text)
            $script:kraViewText = $Text
            Mock Invoke-CertUtil {
                [pscustomobject]@{ ExitCode = 0; Output = $script:kraViewText; Text = $script:kraViewText; Command = 'certutil -view' }
            }

            $rows = @(Get-ArchivedKeyRequests -CertUtilPath 'certutil')
            $rows.Count | Should -Be 2
            $rows.RequestID | Should -Be @(7, 9)
            $rows[0].Requester | Should -Be 'LAB\alice'
            $rows[0].Template | Should -Be 'UserArchival'
            $rows[0].Serial | Should -Be '61000000001234567890abcdef'
            $rows[0].KeyRecoveryHashes | Should -Match '^4e9b1f0c'
            $rows[1].Template | Should -Be 'EFSArchival'

            Should -Invoke Invoke-CertUtil -Times 1 -Exactly -ParameterFilter { $ArgumentList -contains '-restrict' }
        }
    }

    It 'falls back to an unrestricted view when the restriction is rejected' {
        InModuleScope krarecover -Parameters @{ Text = $script:viewFixture } {
            param($Text)
            $script:kraViewText = $Text
            Mock Invoke-CertUtil {
                if ($ArgumentList -contains '-restrict') {
                    return [pscustomobject]@{ ExitCode = 1; Output = 'Invalid column name in -restrict'; Text = 'Invalid column name in -restrict'; Command = 'certutil -view' }
                }
                return [pscustomobject]@{ ExitCode = 0; Output = $script:kraViewText; Text = $script:kraViewText; Command = 'certutil -view' }
            }

            $rows = @(Get-ArchivedKeyRequests)
            $rows.Count | Should -Be 2
            Should -Invoke Invoke-CertUtil -Times 1 -Exactly -ParameterFilter { $ArgumentList -contains '-restrict' }
            Should -Invoke Invoke-CertUtil -Times 1 -Exactly -ParameterFilter { $ArgumentList -notcontains '-restrict' }
        }
    }

    It 'returns an empty set and warns when certutil fails twice' {
        InModuleScope krarecover {
            Mock Invoke-CertUtil {
                [pscustomobject]@{ ExitCode = 1; Output = 'Access is denied.'; Text = 'Access is denied.'; Command = 'certutil -view' }
            }
            $rows = @(Get-ArchivedKeyRequests -WarningAction SilentlyContinue)
            $rows.Count | Should -Be 0
        }
    }
}

Describe 'Invoke-KraRecover' {
    BeforeEach {
        $script:outDir = Join-Path ([System.IO.Path]::GetTempPath()) ('krarecover-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        [void](New-Item -ItemType Directory -Path $script:outDir -Force)
        $script:pfxPath = Join-Path $script:outDir 'kra.pfx'
        Set-Content -LiteralPath $script:pfxPath -Value 'not-a-real-pfx'
    }

    AfterEach {
        Remove-Item -LiteralPath $script:outDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'writes one CSV row per request with the six spec columns' {
        InModuleScope krarecover -Parameters @{ OutDir = $script:outDir; Pfx = $script:pfxPath } {
            param($OutDir, $Pfx)
            Mock Invoke-CertUtil {
                if ($ArgumentList -contains '-getkey') {
                    Set-Content -LiteralPath $ArgumentList[-1] -Value 'blob'
                    return [pscustomobject]@{ ExitCode = 0; Output = 'CertUtil: -getkey command completed successfully.'; Text = ''; Command = 'certutil -getkey' }
                }
                if ($ArgumentList -contains '-recoverkey') {
                    Set-Content -LiteralPath $ArgumentList[-1] -Value 'pfx'
                    return [pscustomobject]@{ ExitCode = 0; Output = 'CertUtil: -recoverkey command completed successfully.'; Text = ''; Command = 'certutil -recoverkey' }
                }
                return [pscustomobject]@{ ExitCode = 0; Output = ''; Text = ''; Command = 'certutil' }
            }
            Mock Import-KraCertificate {
                [pscustomobject]@{ Thumbprint = 'AABBCC'; Imported = $true; Subject = 'CN=Administrator'; NotAfter = (Get-Date).AddYears(1) }
            }
            Mock Remove-KraCertificate { 1 }
            Mock Get-CaRequestInfo {
                [pscustomobject]@{ RequestID = $RequestId; Requester = 'LAB\alice'; Template = 'UserArchival'; Serial = '6100AABB' }
            }

            $csv = Join-Path $OutDir 'recover.csv'
            $result = Invoke-KraRecover -RequestId 7 -OutDir $OutDir -KraPfx $Pfx -CsvPath $csv

            $result.Total | Should -Be 1
            $result.Recovered | Should -Be 1
            Test-Path -LiteralPath (Join-Path $OutDir '7.pfx') | Should -BeTrue

            $rows = @(Import-Csv -LiteralPath $csv)
            $rows.Count | Should -Be 1
            ($rows[0].PSObject.Properties.Name -join ',') | Should -Be 'RequestID,Requester,Template,Serial,Recovered,Error'
            $rows[0].RequestID | Should -Be '7'
            $rows[0].Requester | Should -Be 'LAB\alice'
            $rows[0].Template | Should -Be 'UserArchival'
            $rows[0].Serial | Should -Be '6100AABB'
            $rows[0].Recovered | Should -Be 'Y'
            $rows[0].Error | Should -Be ''

            # KRA certificate imported for the run and removed afterwards.
            Should -Invoke Remove-KraCertificate -Times 1 -Exactly
        }
    }

    It 'captures the getkey error text in the CSV and still cleans up' {
        InModuleScope krarecover -Parameters @{ OutDir = $script:outDir; Pfx = $script:pfxPath } {
            param($OutDir, $Pfx)
            Mock Invoke-CertUtil {
                [pscustomobject]@{
                    ExitCode = 1
                    Output   = 'CertUtil: -getkey command FAILED: 0x80070005 (WIN32: 5): Access is denied.'
                    Text     = "CertUtil: -getkey command FAILED: 0x80070005 (WIN32: 5): Access is denied.`r`nCertUtil: -getkey command FAILED"
                    Command  = 'certutil -getkey'
                }
            }
            Mock Import-KraCertificate {
                [pscustomobject]@{ Thumbprint = 'AABBCC'; Imported = $true; Subject = 'CN=Administrator'; NotAfter = (Get-Date).AddYears(1) }
            }
            Mock Remove-KraCertificate { 1 }
            Mock Get-CaRequestInfo { [pscustomobject]@{ RequestID = $RequestId; Requester = 'LAB\alice'; Template = 'UserArchival'; Serial = '6100AABB' } }

            $csv = Join-Path $OutDir 'recover-fail.csv'
            $result = Invoke-KraRecover -RequestId 7 -OutDir $OutDir -KraPfx $Pfx -CsvPath $csv

            $result.Recovered | Should -Be 0
            $rows = @(Import-Csv -LiteralPath $csv)
            $rows[0].Recovered | Should -Be 'N'
            $rows[0].Error | Should -Match 'getkey:'
            $rows[0].Error | Should -Match '0x80070005'
            $rows[0].Error | Should -Match 'Access is denied'
            $rows[0].Error | Should -Not -Match "`n"
            Test-Path -LiteralPath (Join-Path $OutDir '7.pfx') | Should -BeFalse
            Should -Invoke Remove-KraCertificate -Times 1 -Exactly
        }
    }

    It 'captures the recoverkey error when the KRA certificate does not match the blob' {
        InModuleScope krarecover -Parameters @{ OutDir = $script:outDir; Pfx = $script:pfxPath } {
            param($OutDir, $Pfx)
            Mock Invoke-CertUtil {
                if ($ArgumentList -contains '-getkey') {
                    Set-Content -LiteralPath $ArgumentList[-1] -Value 'blob'
                    return [pscustomobject]@{ ExitCode = 0; Output = ''; Text = ''; Command = 'certutil -getkey' }
                }
                return [pscustomobject]@{
                    ExitCode = 1
                    Output   = 'CertUtil: -recoverkey command FAILED: 0x80092004 (-2146885628 CRYPT_E_NOT_FOUND)'
                    Text     = 'CertUtil: -recoverkey command FAILED: 0x80092004 (-2146885628 CRYPT_E_NOT_FOUND)'
                    Command  = 'certutil -recoverkey'
                }
            }
            Mock Import-KraCertificate {
                [pscustomobject]@{ Thumbprint = 'DEADBEEF'; Imported = $false; Subject = 'CN=Other KRA'; NotAfter = (Get-Date).AddYears(1) }
            }
            Mock Remove-KraCertificate { 0 }
            Mock Get-CaRequestInfo { [pscustomobject]@{ RequestID = $RequestId; Requester = 'LAB\alice'; Template = 'UserArchival'; Serial = '6100AABB' } }

            $csv = Join-Path $OutDir 'recover-rk-fail.csv'
            [void](Invoke-KraRecover -RequestId 7 -OutDir $OutDir -KraPfx $Pfx -CsvPath $csv)

            $rows = @(Import-Csv -LiteralPath $csv)
            $rows[0].Recovered | Should -Be 'N'
            $rows[0].Error | Should -Match 'recoverkey:'
            $rows[0].Error | Should -Match '0x80092004'
            # The certificate was already in the store, so nothing is removed.
            Should -Invoke Remove-KraCertificate -Times 0 -Exactly
        }
    }

    It 'refuses to run without a KRA certificate' {
        InModuleScope krarecover -Parameters @{ OutDir = $script:outDir } {
            param($OutDir)
            { Invoke-KraRecover -RequestId 7 -OutDir $OutDir } | Should -Throw -ExpectedMessage '*KraPfx*'
        }
    }

    It 'reports the HTTP-style summary and returns rows with -PassThru' {
        InModuleScope krarecover -Parameters @{ OutDir = $script:outDir; Pfx = $script:pfxPath } {
            param($OutDir, $Pfx)
            Mock Invoke-CertUtil {
                if ($ArgumentList -contains '-getkey') { Set-Content -LiteralPath $ArgumentList[-1] -Value 'blob'; return [pscustomobject]@{ ExitCode = 0; Output = ''; Text = ''; Command = '' } }
                Set-Content -LiteralPath $ArgumentList[-1] -Value 'pfx'
                return [pscustomobject]@{ ExitCode = 0; Output = ''; Text = ''; Command = '' }
            }
            Mock Import-KraCertificate { [pscustomobject]@{ Thumbprint = 'AABBCC'; Imported = $true; Subject = 'CN=x'; NotAfter = (Get-Date) } }
            Mock Remove-KraCertificate { 1 }
            Mock Get-CaRequestInfo { [pscustomobject]@{ RequestID = $RequestId; Requester = 'LAB\alice'; Template = 'T'; Serial = 'S' } }

            $rows = @(Invoke-KraRecover -RequestId @(7, 8) -OutDir $OutDir -KraPfx $Pfx -PassThru)
            $rows.Count | Should -Be 2
            ($rows | Where-Object Recovered -EQ 'Y').Count | Should -Be 2
        }
    }
}

Describe 'Get-KraContainer (offline JSON)' {
    It 'flags non-default principals with write access only' {
        InModuleScope krarecover -Parameters @{ Fixture = $script:containerFixture } {
            param($Fixture)
            $report = Get-KraContainer -FromJson $Fixture

            $report.ObjectCount | Should -Be 2
            $report.CertificateCount | Should -Be 2
            $report.SuspiciousCount | Should -Be 2
            $report.ContainerDn | Should -Match 'CN=KRA'

            $admin = $report.Objects | Where-Object Object -EQ 'Administrator'
            @($admin.WriteAces).Count | Should -Be 1
            $admin.WriteAces[0].Principal | Should -Be 'LAB\alice'
            $admin.WriteAces[0].Rights | Should -Contain 'WriteProperty'
            @($admin.WriteAces | Where-Object Principal -EQ 'LAB\bob').Count | Should -Be 0   # deny ACE
            @($admin.WriteAces | Where-Object Principal -Match 'SYSTEM|Domain Admins').Count | Should -Be 0

            $rogue = $report.Objects | Where-Object Object -EQ 'KRA-Rogue'
            $rogue.WriteAces[0].Principal | Should -Be 'LAB\svc-backup'
            $rogue.WriteAces[0].Rights | Should -Contain 'GenericWrite'
        }
    }

    It 'marks expired certificates and keeps the validity window' {
        InModuleScope krarecover -Parameters @{ Fixture = $script:containerFixture } {
            param($Fixture)
            $report = Get-KraContainer -FromJson $Fixture
            $rogueCert = ($report.Objects | Where-Object Object -EQ 'KRA-Rogue').Certificates[0]
            $rogueCert.Expired | Should -BeTrue
            ([datetime]$rogueCert.NotAfter).ToString('yyyy-MM-dd') | Should -Be '2026-06-01'
            $rogueCert.Thumbprint | Should -Be 'AABBCCDDEEFF00112233445566778899AABBCCDD'
        }
    }

    It 'saves a baseline and reports no change against itself' {
        InModuleScope krarecover -Parameters @{ Fixture = $script:containerFixture } {
            param($Fixture)
            $baselinePath = Join-Path ([System.IO.Path]::GetTempPath()) ('kra-baseline-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.json')
            try {
                $null = Get-KraContainer -FromJson $Fixture -SaveBaseline $baselinePath
                Test-Path -LiteralPath $baselinePath | Should -BeTrue
                $report = Get-KraContainer -FromJson $Fixture -Baseline $baselinePath
                $report.Diff.Changed | Should -BeFalse
            }
            finally {
                Remove-Item -LiteralPath $baselinePath -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

Describe 'KRA security descriptor status' {
    It 'flags a non-default write ACE in a parsed descriptor' {
        $bytes = New-TestSecurityDescriptorBytes -Dacl '(A;;WP;;;S-1-5-21-1-2-3-1105)(A;;GA;;;SY)(A;;GA;;;BA)'

        InModuleScope krarecover -Parameters @{ Bytes = $bytes } {
            param($Bytes)
            $parsed = ConvertFrom-KraSecurityDescriptor -BinaryForm $Bytes
            $parsed.Status | Should -Be 'Parsed'
            @($parsed.Aces).Count | Should -Be 3
            @($parsed.Aces | Where-Object { ([long]$_.mask -band 0x20) -ne 0 }).Count | Should -Be 1

            $report = ConvertTo-KraContainerReport -Objects @([pscustomobject]@{
                    cn             = 'KRA-Test'
                    objectClass    = @('user')
                    certificates   = @()
                    aces           = @($parsed.Aces)
                    securityStatus = $parsed.Status
                })
            $report.Objects[0].Status | Should -Be 'Parsed'
            $report.SuspiciousCount | Should -Be 1
            $report.Objects[0].WriteAces[0].Principal | Should -Be 'S-1-5-21-1-2-3-1105'
            $report.Objects[0].WriteAces[0].Rights | Should -Contain 'WriteProperty'
            $report.AuditStatus | Should -Be 'Complete'
            $report.Verdict | Should -Be 'Suspicious'
            $report.Clean | Should -BeFalse
        }
    }

    It 'reports no suspicious ACE when the DACL has only default principals' {
        $bytes = New-TestSecurityDescriptorBytes -Dacl '(A;;GA;;;SY)(A;;GA;;;BA)'

        InModuleScope krarecover -Parameters @{ Bytes = $bytes } {
            param($Bytes)
            $parsed = ConvertFrom-KraSecurityDescriptor -BinaryForm $Bytes
            $parsed.Status | Should -Be 'Parsed'

            $report = ConvertTo-KraContainerReport -Objects @([pscustomobject]@{
                    cn             = 'KRA-Test'
                    objectClass    = @('user')
                    certificates   = @()
                    aces           = @($parsed.Aces)
                    securityStatus = $parsed.Status
                })
            $report.SuspiciousCount | Should -Be 0
            @($report.Objects[0].WriteAces).Count | Should -Be 0
            $report.AuditStatus | Should -Be 'Complete'
            $report.Verdict | Should -Be 'Clean'
            $report.Clean | Should -BeTrue
        }
    }

    It 'marks an unreadable object explicitly and does not call it clean' {
        $path = Join-Path ([System.IO.Path]::GetTempPath()) ('kra-unreadable-' + [guid]::NewGuid().ToString('N') + '.json')
        try {
            @{
                container = 'CN=KRA,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local'
                objects   = @(@{
                        cn             = 'Administrator'
                        objectClass    = @('user')
                        certificates   = @()
                        aces           = @()
                        securityStatus = 'Unreadable'
                        securityError  = 'Access is denied.'
                    })
            } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $path -Encoding UTF8

            InModuleScope krarecover -Parameters @{ Path = $path } {
                param($Path)
                $report = Get-KraContainer -FromJson $Path
                $report.Objects[0].Status | Should -Be 'Unreadable'
                $report.Objects[0].SecurityError | Should -Be 'Access is denied.'
                $report.SuspiciousCount | Should -Be 0
                $report.UnreadableCount | Should -Be 1
                $report.UnparsedCount | Should -Be 1
                $report.AuditStatus | Should -Be 'Incomplete'
                $report.AuditComplete | Should -BeFalse
                $report.Verdict | Should -Be 'Incomplete'
                $report.Clean | Should -BeFalse
                { Get-KraContainer -FromJson $Path -Strict } | Should -Throw -ExpectedMessage '*incomplete*'
            }
        }
        finally {
            Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        }
    }

    It 'marks a malformed descriptor as Error instead of zero ACEs' {
        InModuleScope krarecover {
            $parsed = ConvertFrom-KraSecurityDescriptor -BinaryForm (New-Object byte[] 20)
            $parsed.Status | Should -Be 'Error'
            @($parsed.Aces).Count | Should -Be 0
            $parsed.Error | Should -Not -BeNullOrEmpty
        }
    }
}

Describe 'Compare-KraBaseline' {
    It 'detects a new KRA object and a new write ACE' {
        InModuleScope krarecover {
            $previous = [pscustomobject]@{
                Objects = @(
                    [pscustomobject]@{
                        Object = 'Administrator'
                        Certificates = @([pscustomobject]@{ Thumbprint = 'AA'; Subject = 'CN=A'; NotAfter = '2030-01-01' })
                        WriteAces = @()
                    }
                )
            }
            $current = [pscustomobject]@{
                Objects = @(
                    [pscustomobject]@{
                        Object = 'Administrator'
                        Certificates = @([pscustomobject]@{ Thumbprint = 'AA'; Subject = 'CN=A'; NotAfter = '2030-01-01' })
                        WriteAces = @([pscustomobject]@{ Principal = 'LAB\alice'; Rights = @('WriteProperty'); Mask = '0x00000020' })
                    }
                    [pscustomobject]@{
                        Object = 'KRA-Rogue'
                        Certificates = @([pscustomobject]@{ Thumbprint = 'BB'; Subject = 'CN=B'; NotAfter = '2031-01-01' })
                        WriteAces = @()
                    }
                )
            }

            $diff = Compare-KraBaseline -Current $current -Previous $previous
            $diff.Changed | Should -BeTrue
            $diff.AddedObjects | Should -Contain 'KRA-Rogue'
            $diff.AddedCerts[0].Thumbprint | Should -Be 'BB'
            $diff.AddedWriteAces[0].Principal | Should -Be 'LAB\alice'
        }
    }
}

Describe 'Access mask decoding' {
    It 'decodes the write bits used by the KRA container' {
        InModuleScope krarecover {
            (Get-AceRights -Mask 0x10000000) | Should -Contain 'GenericAll'
            (Get-AceRights -Mask 0x40000000) | Should -Contain 'GenericWrite'
            (Get-AceRights -Mask 0x00000020) | Should -Contain 'WriteProperty'
            (Get-AceRights -Mask 0x00040000) | Should -Contain 'WriteDacl'
            (Get-AceRights -Mask 0x00020000) | Should -Not -Contain 'WriteProperty'
        }
    }
}

Describe 'Get-CaRequestInfo' {
    It 'maps the certutil fields to RequestID, Requester, Template, Serial' {
        InModuleScope krarecover -Parameters @{ Text = $script:viewFixture } {
            param($Text)
            $script:kraViewText = $Text
            Mock Invoke-CertUtil { [pscustomobject]@{ ExitCode = 0; Output = $script:kraViewText; Text = $script:kraViewText; Command = 'certutil -view' } }
            $info = Get-CaRequestInfo -RequestId 7
            $info.Requester | Should -Be 'LAB\alice'
            $info.Template | Should -Be 'UserArchival'
            $info.Serial | Should -Be '61000000001234567890abcdef'
        }
    }

    It 'returns null when the row cannot be read' {
        InModuleScope krarecover {
            Mock Invoke-CertUtil { [pscustomobject]@{ ExitCode = 1; Output = 'Access is denied.'; Text = 'Access is denied.'; Command = '' } }
            Get-CaRequestInfo -RequestId 99 | Should -BeNullOrEmpty
        }
    }
}

Describe 'AST parse' {
    It 'parses every PowerShell file in the tool' {
        $script = Join-Path $PSScriptRoot 'ast-parse.ps1'
        & $script | Out-Null
        $LASTEXITCODE | Should -Be 0
    }
}
