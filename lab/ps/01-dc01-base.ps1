<#
01-dc01-base.ps1
Base configuration for the DC before promotion: lab NIC addressing, DNS client,
firewall off (isolated lab network only), time zone, RDP on, hostname check.

Design notes:
 - The VM has two NICs: nic1 = host-only lab segment (10.0.0.0/24, no DHCP),
   nic2 = NAT (10.0.2.0/24, DHCP) for Windows Update and tool downloads.
   The lab NIC is identified as the physical adapter that is NOT the NAT one,
   so the script does not depend on Windows' adapter naming.
 - Firewall is disabled on all profiles. The lab segment is a dedicated
   VirtualBox host-only network with no route to the corporate LAN, and the
   later waves need SMB/LDAP/HTTP/RPC inbound from the attacker.
#>

param([string]$Mac = '')
$ErrorActionPreference = 'Stop'
$IpAddress  = '10.0.0.10'
$DnsServers = @('127.0.0.1')
$Hostname   = 'DC01'
$LogDir     = 'C:\lab\logs'
New-Item -ItemType Directory -Force -Path $LogDir, 'C:\lab\export' | Out-Null
Start-Transcript -Path "$LogDir\01-dc01-base.log" -Append | Out-Null

Write-Host "=== 01-dc01-base start: $env:COMPUTERNAME ==="

# --- 1. identify adapters -------------------------------------------------
# nic1 (host-only lab segment) is identified by MAC address, passed in by
# build.sh from VBoxManage. The "adapter that is not on 10.0.2.x" heuristic is
# not reliable: when the NAT DHCP lease has not arrived yet it picks the NAT
# adapter and puts the lab address on the wrong NIC. That is what happened on
# CA01 during the first build.
$phys = @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' })
function normmac($m) { ($m -replace '[^0-9A-Fa-f]', '').ToUpper() }

$labIf = $null
if ($Mac) {
    $labIf = $phys | Where-Object { (normmac $_.MacAddress) -eq (normmac $Mac) } | Select-Object -First 1
}
if (-not $labIf) {
    Write-Host "WARNING: no NIC matched mac=$Mac, falling back to the NAT-address heuristic"
    $natIp = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
             Where-Object { $_.IPAddress -like '10.0.2.*' } | Select-Object -First 1
    $skip = if ($natIp) { $natIp.InterfaceIndex } else { -1 }
    $labIf = $phys | Where-Object { $_.ifIndex -ne $skip } | Select-Object -First 1
}
if (-not $labIf) { throw "Could not identify the lab adapter (phys=$($phys.Name -join ','))" }
Write-Host "Lab adapter: $($labIf.Name) ifIndex=$($labIf.ifIndex) mac=$($labIf.MacAddress)"

# --- 2. addressing --------------------------------------------------------
# Clear lab addressing and the LAB name from any other adapter first, so a
# re-run (or a previous run that picked the wrong NIC) converges.
foreach ($a in $phys) {
    if ($a.ifIndex -ne $labIf.ifIndex) {
        Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -like '10.0.0.*' } |
            Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
        if ($a.Name -eq 'LAB') { Rename-NetAdapter -Name 'LAB' -NewName 'OLD-LAB' -ErrorAction SilentlyContinue }
    }
}
if ($labIf.Name -ne 'LAB') { Rename-NetAdapter -Name $labIf.Name -NewName 'LAB' -ErrorAction SilentlyContinue }
foreach ($a in @(Get-NetAdapter -Physical)) {
    if ($a.Name -eq 'OLD-LAB') { Rename-NetAdapter -Name 'OLD-LAB' -NewName 'NAT' -ErrorAction SilentlyContinue }
}
Get-NetIPAddress -InterfaceIndex $labIf.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -ne $IpAddress } |
    Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
if (-not (Get-NetIPAddress -InterfaceIndex $labIf.ifIndex -IPAddress $IpAddress -ErrorAction SilentlyContinue)) {
    New-NetIPAddress -InterfaceIndex $labIf.ifIndex -IPAddress $IpAddress -PrefixLength 24 | Out-Null
}
# No default gateway on the lab NIC: the NAT adapter keeps the default route.
Set-DnsClientServerAddress -InterfaceIndex $labIf.ifIndex -ServerAddresses $DnsServers
Set-NetConnectionProfile -InterfaceIndex $labIf.ifIndex -NetworkCategory Private -ErrorAction SilentlyContinue

# Never register a NAT address in AD-integrated DNS.
foreach ($a in $phys) {
    if ($a.ifIndex -ne $labIf.ifIndex) {
        Set-DnsClient -InterfaceIndex $a.ifIndex -RegisterThisConnectionsAddress $false -ErrorAction SilentlyContinue
    }
}

# --- 3. firewall, time zone, RDP -----------------------------------------
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled False
Set-TimeZone -Id 'UTC' -ErrorAction SilentlyContinue
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
Enable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue

# --- 3b. Windows Update hard off -----------------------------------------
# Project requirement: the baseline must stay UNPATCHED. Certifried, ESC6 and
# the legacy ESC9/ESC10 behaviour all changed with Windows security updates.
$wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$au = "$wu\AU"
New-Item -Path $wu -Force | Out-Null
New-Item -Path $au -Force | Out-Null
Set-ItemProperty -Path $wu -Name 'DoNotConnectToWindowsUpdateInternetLocations' -Value 1 -Type DWord
Set-ItemProperty -Path $wu -Name 'DisableWindowsUpdateAccess' -Value 1 -Type DWord
Set-ItemProperty -Path $wu -Name 'SetDisableUXWUAccess' -Value 1 -Type DWord
Set-ItemProperty -Path $au -Name 'NoAutoUpdate' -Value 1 -Type DWord
Set-ItemProperty -Path $au -Name 'AUOptions' -Value 1 -Type DWord
foreach ($svc in 'wuauserv', 'UsoSvc', 'WaaSMedicSvc', 'DoSvc') {
    try { Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue } catch { }
    try { Set-Service -Name $svc -StartupType Disabled -ErrorAction Stop } catch { Write-Host "could not disable $svc" }
}
Get-Service wuauserv, UsoSvc -ErrorAction SilentlyContinue | Select-Object Name, Status, StartType |
    Format-Table -AutoSize | Out-String | Write-Host

# --- 4. hostname ---------------------------------------------------------
if ($env:COMPUTERNAME -ne $Hostname) {
    Write-Host "Renaming $env:COMPUTERNAME -> $Hostname"
    Rename-Computer -NewName $Hostname -Force
    Stop-Transcript | Out-Null
    Restart-Computer -Force
    return
}

# --- 5. verify -----------------------------------------------------------
Write-Host "--- ipconfig ---"
Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias,IPAddress,PrefixLength | Format-Table -AutoSize | Out-String | Write-Host
Write-Host "--- dns ---"
Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object InterfaceAlias,ServerAddresses | Format-Table -AutoSize | Out-String | Write-Host
Write-Host "RESULT: BASE_OK host=$env:COMPUTERNAME"
Stop-Transcript | Out-Null
