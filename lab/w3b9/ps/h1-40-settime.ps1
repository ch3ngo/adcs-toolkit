# h1-40-settime.ps1 - put a guest on UTC at the host's epoch (removes the
# lab clock skew that makes freshly built leaves "not yet valid").
#   -Epoch 1796280501
param([long]$Epoch)
$ErrorActionPreference = 'Continue'
Set-TimeZone -Id 'UTC' -ErrorAction SilentlyContinue
$t = [datetime]::UnixEpoch.AddSeconds($Epoch).ToUniversalTime()
Set-Date -Date $t | Out-Null
"timezone=$((Get-TimeZone).Id)"
"before_check=$($t.ToString('o'))"
"utcnow=$((Get-Date).ToUniversalTime().ToString('o'))"
'~DONE'
