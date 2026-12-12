#Requires -Version 5.1
<#
    AST parse gate for every PowerShell file in this tool.

    Parses each .ps1 / .psm1 / .psd1 with the PowerShell parser and fails on
    any parse error. Runs under portable pwsh on Linux, so it can be part of
    the test suite even when the CA itself is not reachable.

    Usage:
        pwsh -NoProfile -File tests/ast-parse.ps1
        pwsh -NoProfile -File tests/ast-parse.ps1 -Root ..
#>
[CmdletBinding()]
param(
    [string]$Root = (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path))
)

$files = Get-ChildItem -LiteralPath $Root -Recurse -File -Include *.ps1, *.psm1, *.psd1 |
    Where-Object { $_.FullName -notmatch '[\\/]\.tools[\\/]' -and $_.FullName -notmatch '[\\/]\.git[\\/]' }

$failures = New-Object System.Collections.Generic.List[object]

foreach ($file in $files) {
    $tokens = $null
    $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)

    if ($errors.Count -gt 0) {
        foreach ($err in $errors) {
            $failures.Add([pscustomobject]@{
                    File    = $file.FullName
                    Line    = $err.Extent.StartLineNumber
                    Message = $err.Message
                })
        }
    }
    else {
        Write-Verbose ("OK   {0}  ({1} tokens)" -f $file.Name, $tokens.Count)
    }
}

if ($failures.Count -gt 0) {
    $failures | Format-Table -AutoSize | Out-String | Write-Host
    Write-Error ("AST parse failed for {0} error(s) in {1} file(s)." -f $failures.Count, ($failures.File | Select-Object -Unique).Count)
    exit 1
}

Write-Host ("AST parse OK: {0} PowerShell file(s)." -f $files.Count)
exit 0
