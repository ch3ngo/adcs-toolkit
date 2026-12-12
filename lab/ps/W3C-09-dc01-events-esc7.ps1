param(
    [string]$OutDir = 'C:\lab\events-esc7-dc',
    [datetime]$StartTime = (Get-Date).AddHours(-3),
    [datetime]$EndTime = (Get-Date).AddHours(1)
)
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# 4768 with certificate fields
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4768; StartTime=$StartTime; EndTime=$EndTime} -ErrorAction SilentlyContinue |
    ForEach-Object {
        $x = [xml]$_.ToXml(); $d = @{}
        foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        [pscustomobject]@{
            TimeCreated = $_.TimeCreated
            TargetUser  = $d['TargetUserName']
            CertIssuer  = $d['CertIssuerName']
            CertSerial  = $d['CertSerialNumber']
            CertThumb   = $d['CertThumbprint']
            Status      = $d['Status']
            IpAddress   = $d['IpAddress']
        }
    } | Export-Csv "$OutDir\4768-certs.csv" -NoTypeInformation -Encoding UTF8

# 5136 on the pKIEnrollmentService object (CA security rewrite) and the NTAuth object
$rows = New-Object System.Collections.Generic.List[object]
foreach ($e in Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5136; StartTime=$StartTime; EndTime=$EndTime} -ErrorAction SilentlyContinue) {
    $x = [xml]$e.ToXml(); $d = @{}
    foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    if ($d['ObjectDN'] -match 'Enrollment Services|NTAuthCertificates') {
        $rows.Add([pscustomobject]@{
            TimeCreated = $e.TimeCreated
            ObjectDN    = $d['ObjectDN']
            Attribute   = $d['AttributeLDAPDisplayName']
            Operation   = $d['OperationType']
            Subject     = $d['SubjectUserName']
            Value       = ($d['AttributeValue'] -replace "`n",' ').Substring(0, [Math]::Min(120, ($d['AttributeValue']).Length))
        })
    }
}
$rows | Export-Csv "$OutDir\5136-pki.csv" -NoTypeInformation -Encoding UTF8

# 4624 type 3 Kerberos, to show the forged-certificate logons
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=$StartTime; EndTime=$EndTime} -ErrorAction SilentlyContinue |
    Where-Object { $_.Properties[8].Value -eq 3 -and $_.Properties[10].Value -eq 'Kerberos' } |
    ForEach-Object {
        [pscustomobject]@{
            TimeCreated = $_.TimeCreated
            TargetUser  = $_.Properties[5].Value
            IpAddress   = $_.Properties[18].Value
        }
    } | Export-Csv "$OutDir\logon-4624-krb-type3.csv" -NoTypeInformation -Encoding UTF8

Get-ChildItem $OutDir | Select-Object Name,Length | Format-Table -AutoSize | Out-String
'RESULT: ESC7_DC_EVENTS_DONE'
