<#
w3b10-40-esc16.ps1 (H10)
Drive the DisableExtensionList / EditFlags bit-4 matrix on CA01. Local admin.
Modes:
  Show          print EditFlags, both list locations, service state
  ListOn        add 1.3.6.1.4.1.311.25.2 to the module-level list, restart
  ListOff       remove it from the module-level list, restart
  BitOff        clear EditFlags bit 4 only, restart
  BitOn         set EditFlags bit 4, restart
  PolicyListOn  write the OID into Configuration\<CA>\policy\DisableExtensionList
                (a location that does not exist by default), restart
  PolicyListOff remove the policy-level value, restart
#>
param(
    [ValidateSet('Show','ListOn','ListOff','BitOff','BitOn','PolicyListOn','PolicyListOff')]
    [string]$Mode = 'Show',
    [string]$CAName = 'LAB-CA01-CA',
    [string]$Oid = '1.3.6.1.4.1.311.25.2'
)
$ErrorActionPreference = 'Stop'
$root = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$CAName"
$pol = "$root\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy"
$policyLevel = "$root\policy"
function Get-List([string]$key) {
    try { $v = (Get-ItemProperty -Path $key -Name DisableExtensionList -ErrorAction Stop).DisableExtensionList } catch { return $null }
    return @($v | Where-Object { $_ -ne '' })
}
function Show-State {
    $e = (Get-ItemProperty -Path $pol -Name EditFlags).EditFlags
    Write-Output ("EditFlags = {0} (0x{1:X}) bit4={2}" -f $e,[int]$e,[bool]($e -band 4))
    Write-Output ("module list  = [{0}]" -f ((Get-List $pol) -join ','))
    $pl = Get-List $policyLevel
    if ($null -eq $pl) { Write-Output 'policy-level = (absent)' } else { Write-Output ("policy-level = [{0}]" -f ($pl -join ',')) }
    Write-Output ("certsvc = {0}" -f (Get-Service certsvc).Status)
}
switch ($Mode) {
    'Show' { Show-State }
    'ListOn' {
        $l = @(Get-List $pol) + $Oid | Select-Object -Unique
        New-ItemProperty -Path $pol -Name DisableExtensionList -Value ([string[]]$l) -PropertyType MultiString -Force | Out-Null
        Restart-Service certsvc -Force; Start-Sleep -Seconds 8; Show-State
    }
    'ListOff' {
        $l = @(Get-List $pol) | Where-Object { $_ -ne $Oid }
        if ($l.Count -eq 0) { $l = @('') }
        New-ItemProperty -Path $pol -Name DisableExtensionList -Value ([string[]]$l) -PropertyType MultiString -Force | Out-Null
        Restart-Service certsvc -Force; Start-Sleep -Seconds 8; Show-State
    }
    'BitOff' {
        $e = (Get-ItemProperty -Path $pol -Name EditFlags).EditFlags
        $n = [int]($e -band (-bnot 4))
        Set-ItemProperty -Path $pol -Name EditFlags -Value $n -Type DWord
        Restart-Service certsvc -Force; Start-Sleep -Seconds 8; Show-State
    }
    'BitOn' {
        $e = (Get-ItemProperty -Path $pol -Name EditFlags).EditFlags
        $n = [int]($e -bor 4)
        Set-ItemProperty -Path $pol -Name EditFlags -Value $n -Type DWord
        Restart-Service certsvc -Force; Start-Sleep -Seconds 8; Show-State
    }
    'PolicyListOn' {
        if (-not (Test-Path $policyLevel)) { New-Item -Path $policyLevel | Out-Null }
        New-ItemProperty -Path $policyLevel -Name DisableExtensionList -Value ([string[]]@($Oid)) -PropertyType MultiString -Force | Out-Null
        Restart-Service certsvc -Force; Start-Sleep -Seconds 8; Show-State
    }
    'PolicyListOff' {
        if (Test-Path $policyLevel) { Remove-ItemProperty -Path $policyLevel -Name DisableExtensionList -ErrorAction SilentlyContinue }
        Restart-Service certsvc -Force; Start-Sleep -Seconds 8; Show-State
    }
}
Write-Output 'RESULT: W3B10_ESC16_OK'
