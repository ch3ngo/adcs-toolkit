<#
w3b10-02-ca-state.ps1
Read-only CA-side state: CAInfo (KRA, templates), policy EditFlags, both
DisableExtensionList locations, CA\Security ACL blob, service state.
Runs on CA01 as local Administrator.
#>
$ErrorActionPreference = 'Continue'
$CAName = 'LAB-CA01-CA'
$root = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$CAName"
$pol = "$root\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy"
Write-Output "--- certutil -cainfo ---"
foreach ($i in 'kracount','kraused','kra','xchg','templates') {
    Write-Output "## $i"
    & certutil -config "CA01\$CAName" -cainfo $i 2>&1 | Select-Object -Last 4
}
Write-Output "--- policy EditFlags ---"
$e = (Get-ItemProperty -Path $pol -Name EditFlags).EditFlags
Write-Output ("policy\EditFlags = {0} (0x{1:X}) bit4={2}" -f $e,[int]$e, [bool]($e -band 4))
Write-Output "--- DisableExtensionList locations ---"
foreach ($k in @($pol, "$root\policy", $root)) {
    $v = $null
    try { $v = (Get-ItemProperty -Path $k -Name DisableExtensionList -ErrorAction Stop).DisableExtensionList } catch { $v = $null }
    if ($null -eq $v) { Write-Output ("{0} : (absent)" -f $k) }
    else { Write-Output ("{0} : [{1}] type={2}" -f $k, (@($v) -join ','), (Get-Item $k).GetValueKind('DisableExtensionList')) }
}
Write-Output "--- CA\Security blob ---"
foreach ($k in @($root, "$root\policy")) {
    try { $b = (Get-ItemProperty -Path $k -Name Security -ErrorAction Stop).Security; Write-Output ("{0}\Security len={1} sha256={2}" -f $k, $b.Length, ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-',''))) } catch { Write-Output ("{0}\Security absent" -f $k) }
}
Write-Output "--- registry values of interest ---"
foreach ($n in 'InterfaceFlags','KRAFlags','KRACertCount','KRACertHash','CRLFlags','Active') {
    try { Write-Output ("{0} = {1}" -f $n, (Get-ItemProperty -Path $root -Name $n -ErrorAction Stop).$n) } catch { Write-Output ("{0} absent" -f $n) }
}
Write-Output ("certsvc = {0}" -f (Get-Service certsvc).Status)
Write-Output 'RESULT: W3B10_CA_STATE_OK'
