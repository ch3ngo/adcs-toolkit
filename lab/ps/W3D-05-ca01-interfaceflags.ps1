param([Parameter(Mandatory = $true)][int]$Value, [switch]$NoRestart)
# Wave 3 block 4: set CA\InterfaceFlags to an exact value (Q23) and decode it.
# The toggle only owns 0x200; IF_NORPCICERTREQUEST (0x8) and
# IF_NOREMOTEICERTREQUEST (0x2) need an exact-value write.
$ErrorActionPreference = 'Stop'
$caKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\LAB-CA01-CA'
$before = [int](Get-ItemProperty -Path $caKey -Name InterfaceFlags).InterfaceFlags
Set-ItemProperty -Path $caKey -Name InterfaceFlags -Value ([int]$Value) -Type DWord
if (-not $NoRestart) { Restart-Service certsvc -Force; Start-Sleep -Seconds 8 }
$after = [int](Get-ItemProperty -Path $caKey -Name InterfaceFlags).InterfaceFlags
Write-Host ("InterfaceFlags {0} (0x{0:X}) -> {1} (0x{1:X}) certsvc={2}" -f $before, $after, (Get-Service certsvc).Status)
foreach ($b in @(
        @{ N = 'IF_LOCKICERTREQUEST'; V = 0x1 },
        @{ N = 'IF_NOREMOTEICERTREQUEST'; V = 0x2 },
        @{ N = 'IF_NORPCICERTREQUEST'; V = 0x8 },
        @{ N = 'IF_NOREMOTEICERTADMINBACKUP'; V = 0x40 },
        @{ N = 'IF_ENFORCEENCRYPTICERTREQUEST'; V = 0x200 },
        @{ N = 'IF_ENFORCEENCRYPTICERTADMIN'; V = 0x400 })) {
    Write-Host ("  {0,-32} 0x{1:X4} = {2}" -f $b.N, $b.V, $(if (($after -band $b.V) -ne 0) { 'SET' } else { 'clear' }))
}
'RESULT: INTERFACEFLAGS_SET'
