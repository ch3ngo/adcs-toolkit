$ErrorActionPreference='Continue'
"== certs in LocalMachine\\My =="
Get-ChildItem Cert:\LocalMachine\My | ForEach-Object { "{0} | {1} | eku={2}" -f $_.Thumbprint, $_.Subject, (($_.EnhancedKeyUsageList | ForEach-Object { $_.FriendlyName }) -join ',') }
$all=@(Get-ChildItem Cert:\LocalMachine\My)
foreach($c in $all){ Remove-Item ("Cert:\LocalMachine\My\" + $c.Thumbprint) -Force -ErrorAction SilentlyContinue }
"removed_count=$($all.Count)"
"remaining=$(@(Get-ChildItem Cert:\LocalMachine\My).Count)"
Restart-Service kdc -Force
Start-Sleep -Seconds 5
"kdc=$((Get-Service kdc).Status)"
"RESULT: R2_REMOVE_ALL_CERTS_OK"
