param(
    [string]$OutDir = 'C:\lab\events-esc811-dc',
    [datetime]$StartTime = (Get-Date).AddHours(-3),
    [datetime]$EndTime = (Get-Date).AddHours(1)
)
# Wave 3 block 4: DC01 side of the ESC8/ESC11 relay block.
# 4768 is the PKINIT that uses the relayed certificate; 4662 is the DCSync; 4624
# type 3 records the coercion landing on the attacker, not on the DC, so what is
# kept here is the certificate logon and replication use.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4768,4776,4624,4662; StartTime=$StartTime; EndTime=$EndTime} -ErrorAction SilentlyContinue |
  ForEach-Object {
    $d = @{}; foreach ($n in ([xml]$_.ToXml()).Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    [pscustomobject]@{
      Time          = $_.TimeCreated
      Id            = $_.Id
      Target        = $d['TargetUserName']
      LogonType     = $d['LogonType']
      AuthPackage   = $d['AuthenticationPackageName']
      IpAddress     = $d['IpAddress']
      Workstation   = $d['WorkstationName']
      CertIssuer    = $d['CertIssuerName']
      CertSerial    = $d['CertSerialNumber']
      CertThumb     = $d['CertThumbprint']
      SubjectName   = $d['SubjectUserName']
      ObjectType    = ($d.GetEnumerator() | Where-Object { $_.Key -match 'ObjectType|ObjectName|Properties' } | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ';'
      Status        = $d['Status']
    }
  } | Sort-Object Time | Export-Csv "$OutDir\dc01-4768-4624-4662.csv" -NoTypeInformation -Encoding UTF8

Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4662; StartTime=$StartTime; EndTime=$EndTime} -ErrorAction SilentlyContinue |
  ForEach-Object { $_.ToXml() } | Set-Content "$OutDir\dc01-4662-raw.xml" -Encoding UTF8

'RESULT: ESC811_DC_EVENTS_DONE'
