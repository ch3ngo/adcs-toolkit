<#
W3G-01-dc01-pkinit-state.ps1
Wave 3 block 7: read-only survey of the DC's PKINIT certificate state.
Answers: which certs are in LocalMachine\My, which one could the KDC pick,
and what the boot time was.
#>
$ErrorActionPreference = 'Stop'
Write-Host "=== W3G-01 on $env:COMPUTERNAME ==="
Write-Host ("boot: {0}" -f (Get-CimInstance Win32_OperatingSystem).LastBootUpTime)
Write-Host ("now:  {0}" -f (Get-Date))
Write-Host ''
Write-Host '--- LocalMachine\My ---'
$certs = Get-ChildItem Cert:\LocalMachine\My
if (-not $certs) { Write-Host 'NO CERTS' }
foreach ($c in $certs) {
    Write-Host ("thumbprint={0}" -f $c.Thumbprint)
    Write-Host ("  subject={0}" -f $c.Subject)
    Write-Host ("  issuer={0}" -f $c.Issuer)
    Write-Host ("  notAfter={0}" -f $c.NotAfter)
    Write-Host ("  hasPrivateKey={0}" -f $c.HasPrivateKey)
    Write-Host ("  eku={0}" -f (($c.EnhancedKeyUsageList | ForEach-Object { "$($_.FriendlyName)($($_.ObjectId))" }) -join '; '))
    try {
        $tpl = ($c.Extensions | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.311.21.7' })
        if ($tpl) { $t = [System.Text.Encoding]::Unicode.GetString($tpl.RawData); Write-Host ("  templateExt={0}" -f ($t -replace "`0",'')) }
    } catch {}
    if ($c.HasPrivateKey) {
        try {
            $k = $c.GetRSAPrivateKey()
            Write-Host ("  keyProvider={0}" -f $k.GetType().FullName)
            try { Write-Host ("  providerName={0}" -f $k.Key.Provider.Provider) ; Write-Host ("  keyName={0}" -f $k.Key.KeyName) } catch {}
        } catch { Write-Host ("  keyOpenError={0}" -f $_.Exception.Message) }
    }
}
Write-Host ''
Write-Host '--- kdc service ---'
Get-Service kdc | Format-List Name,Status,StartType
Write-Host '--- KDC certificate selection registry ---'
$k = 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc'
Get-ItemProperty $k | Format-List * | Out-String | Write-Host
Write-Host '~KDC_STATE_DONE'
