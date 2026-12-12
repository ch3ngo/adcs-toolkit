$ev = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4898} -MaxEvents 40
foreach ($e in $ev) {
  $x=[xml]$e.ToXml(); $f=@{}; $x.Event.EventData.Data | ForEach-Object { $f[$_.Name]=$_.'#text' }
  $c = $f['TemplateContent']
  if ($c -match 'ESC4-Writable' -and $c -match 'CT_FLAG_IS_CA') {
    "RECORD=$($e.RecordId) time=$($e.TimeCreated.ToString('HH:mm:ss'))"
    ($c -split "`r?`n") | Where-Object { $_ -match 'flags =|CT_FLAG_IS_CA|pKIKeyUsage|pKIMaxIssuingDepth|Certificate Template Name|ESC4-Writable|Basic Constraints' } | ForEach-Object { $_.Trim() }
  }
}
'~DONE'
