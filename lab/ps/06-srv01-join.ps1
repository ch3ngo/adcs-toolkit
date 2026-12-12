<#
06-srv01-join.ps1
Base configuration for SRV01: lab NIC 10.0.0.12, DNS -> DC01, firewall off,
rename to SRV01 and join lab.local. Same pattern as CA01.
SRV01 is the coercion / relay victim and generic member server for later waves.
#>

param([string]$Mac = '')
$ErrorActionPreference = 'Stop'
$IpAddress   = '10.0.0.12'
$DnsServers  = @('10.0.0.10')
$Hostname    = 'SRV01'
$DomainName  = 'lab.local'
$JoinUser    = 'LAB\Administrator'
$JoinPass    = 'P@ssw0rd'
$LogDir      = 'C:\lab\logs'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
Start-Transcript -Path "$LogDir\06-srv01-join.log" -Append | Out-Null

Write-Host "=== 06-srv01-join start: $env:COMPUTERNAME ==="

# nic1 (host-only lab segment) is identified by MAC address, passed in by
# build.sh from VBoxManage. The "adapter that is not on 10.0.2.x" heuristic is
# not reliable: when the NAT DHCP lease has not arrived yet it picks the NAT
# adapter and puts the lab address on the wrong NIC (that happened on CA01).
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
Set-DnsClientServerAddress -InterfaceIndex $labIf.ifIndex -ServerAddresses $DnsServers
Set-NetConnectionProfile -InterfaceIndex $labIf.ifIndex -NetworkCategory Private -ErrorAction SilentlyContinue
foreach ($a in $phys) {
    if ($a.ifIndex -ne $labIf.ifIndex) {
        Set-DnsClient -InterfaceIndex $a.ifIndex -RegisterThisConnectionsAddress $false -ErrorAction SilentlyContinue
    }
}

Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled False
Set-TimeZone -Id 'UTC' -ErrorAction SilentlyContinue
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
Enable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue

# SMB signing stays at the Windows Server default (required). Print it for the record.
Write-Host "--- smb signing ---"
Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol, EnableSMB2Protocol, RequireSecuritySignature |
    Format-List | Out-String | Write-Host

# Windows Update hard off: the baseline must stay unpatched (project charter).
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

Write-Host "--- dns resolution check against DC01 ---"
# Not fatal: a fresh NIC can need a moment before the DC answers, and the join
# itself is the real test. A warning here keeps the run going.
$ok = $false
for ($i = 0; $i -lt 6 -and -not $ok; $i++) {
    try {
        $r = Resolve-DnsName -Name $DomainName -Server $DnsServers[0] -ErrorAction Stop
        $r | Select-Object Name, IPAddress | Format-Table -AutoSize | Out-String | Write-Host
        $ok = $true
    } catch {
        Write-Host "dns attempt $($i+1) failed: $($_.Exception.Message)"
        Start-Sleep -Seconds 10
    }
}
if (-not $ok) { Write-Host "WARNING: could not resolve $DomainName against $($DnsServers[0])" }

if ($env:COMPUTERNAME -ne $Hostname -or (Get-CimInstance Win32_ComputerSystem).Domain -ne $DomainName) {
    $cred = New-Object System.Management.Automation.PSCredential($JoinUser, (ConvertTo-SecureString $JoinPass -AsPlainText -Force))
    Write-Host "--- joining $DomainName as $Hostname ---"
    Stop-Transcript | Out-Null
    # -NewName must be omitted when the name already matches, otherwise
    # Add-Computer fails with NewNameIsOldName and nothing is joined.
    $joinArgs = @{ DomainName = $DomainName; Credential = $cred; Force = $true; Restart = $true }
    if ($env:COMPUTERNAME -ne $Hostname) { $joinArgs['NewName'] = $Hostname }
    Add-Computer @joinArgs
    return
}

Write-Host "RESULT: JOIN_OK domain=$((Get-CimInstance Win32_ComputerSystem).Domain)"
Stop-Transcript | Out-Null
