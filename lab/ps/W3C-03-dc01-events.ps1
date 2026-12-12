param(
    [string]$OutDir = 'C:\lab\events-esc6-dc',
    [datetime]$StartTime = (Get-Date).AddHours(-3),
    [datetime]$EndTime = (Get-Date).AddHours(1)
)
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

"=== window $($StartTime.ToString('s')) .. $($EndTime.ToString('s')) ===" | Set-Content "$OutDir\window.txt"

# 4768 with certificate fields, via the certlog exporter
try {
    & 'C:\lab\Export-AdcsEvents.ps1' -OutDir $OutDir -StartTime $StartTime -EndTime $EndTime -IncludeRaw
} catch {
    "4768 export error: $($_.Exception.Message)" | Add-Content "$OutDir\window.txt"
}

# System-log KDC events 39/40/41
Get-WinEvent -FilterHashtable @{LogName='System'; Id=39,40,41; StartTime=$StartTime; EndTime=$EndTime} -ErrorAction SilentlyContinue |
    Select-Object TimeCreated,Id,ProviderName,@{n='Message';e={$_.Message}} |
    Export-Csv "$OutDir\kdc-39-40-41.csv" -NoTypeInformation -Encoding UTF8

# Security 4624 type 3 Kerberos (the Schannel LDAPS logons show as type 3 Kerberos)
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=$StartTime; EndTime=$EndTime} -ErrorAction SilentlyContinue |
    Where-Object { $_.Properties[8].Value -eq 3 -and $_.Properties[10].Value -eq 'Kerberos' } |
    ForEach-Object {
        [pscustomobject]@{
            TimeCreated = $_.TimeCreated
            TargetUser  = $_.Properties[5].Value
            LogonType   = $_.Properties[8].Value
            Package     = $_.Properties[10].Value
            Workstation = $_.Properties[11].Value
            IpAddress   = $_.Properties[18].Value
        }
    } | Export-Csv "$OutDir\logon-4624-krb-type3.csv" -NoTypeInformation -Encoding UTF8

# 4768 raw (for the fixture and the write-up)
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4768; StartTime=$StartTime; EndTime=$EndTime} -ErrorAction SilentlyContinue |
    ForEach-Object {
        $x = [xml]$_.ToXml()
        $d = @{}
        foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        [pscustomobject]@{
            TimeCreated  = $_.TimeCreated
            TargetUser   = $d['TargetUserName']
            CertIssuer   = $d['CertIssuerName']
            CertSerial   = $d['CertSerialNumber']
            CertThumb    = $d['CertThumbprint']
            Status       = $d['Status']
            IpAddress    = $d['IpAddress']
        }
    } | Export-Csv "$OutDir\4768-certs.csv" -NoTypeInformation -Encoding UTF8

Get-ChildItem $OutDir | Select-Object Name,Length | Format-Table -AutoSize | Out-String
'RESULT: ESC6_DC_EVENTS_DONE'
