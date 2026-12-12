<#
H14-01-ca01-state.ps1
Block H14 (Certighost residuals): capture the patched CA's build, edit flags and
the 4886/4888 events for the request matrix, into C:\lab for copy-out.
#>
$ErrorActionPreference = 'Continue'
$out = 'C:\lab\h14-ca-state.txt'
$ev  = 'C:\lab\h14-events.txt'

"=== build ===" | Out-File $out -Encoding utf8
(Get-Item C:\Windows\System32\certsrv.exe).VersionInfo | Select-Object FileVersion,ProductVersion | Format-List | Out-String | Out-File $out -Append -Encoding utf8
(Get-Item C:\Windows\System32\certpdef.dll).VersionInfo | Select-Object FileVersion | Format-List | Out-String | Out-File $out -Append -Encoding utf8
(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuild | Out-File $out -Append -Encoding utf8
(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR | Out-File $out -Append -Encoding utf8

"=== policy\EditFlags (module, what the policy reads) ===" | Out-File $out -Append -Encoding utf8
certutil -getreg policy\EditFlags 2>&1 | Out-String | Out-File $out -Append -Encoding utf8
"=== CA\EditFlags (CA key) ===" | Out-File $out -Append -Encoding utf8
certutil -getreg CA\EditFlags 2>&1 | Out-String | Out-File $out -Append -Encoding utf8
"=== CA\AuditFilter ===" | Out-File $out -Append -Encoding utf8
certutil -getreg CA\AuditFilter 2>&1 | Out-String | Out-File $out -Append -Encoding utf8

"=== 4886/4888 for RequestID 77-110 ===" | Out-File $ev -Encoding utf8
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4886,4888} -MaxEvents 120 -ErrorAction SilentlyContinue |
    Sort-Object TimeCreated |
    ForEach-Object {
        $m = $_.Message
        if ($m -match 'Request ID:\s*(\d+)') {
            $id = [int]$Matches[1]
            if ($id -ge 77 -and $id -le 110) {
                "===== $($_.Id) $($_.TimeCreated)" | Out-File $ev -Append -Encoding utf8
                ($m -split [Environment]::NewLine | Where-Object { $_ -match 'Request ID|Requester|cdc:|rmd:|SAN:|Disposition:' }) -join "`n" | Out-File $ev -Append -Encoding utf8
            }
        }
    }
'RESULT: H14_CA_STATE_OK'
