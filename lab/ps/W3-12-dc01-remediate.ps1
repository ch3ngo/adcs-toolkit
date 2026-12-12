<#
W3-12-dc01-remediate.ps1
Wave 3: apply the documented remediation for ESC1, ESC2 and ESC3 on the
templates, so the attack can be re-run against the fixed state.

ESC1  remove CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT from ESC1-SAN
      (msPKI-Certificate-Name-Flag 0x1 -> 0x82000000 = DN subject + UPN SAN)
ESC2  remove Any Purpose from ESC2-AnyPurpose
      (pKIExtendedKeyUsage and msPKI-Certificate-Application-Policy -> client auth)
ESC3  remove the Certificate Request Agent EKU from ESC3-Agent
      (both attributes -> client auth)

Revision is bumped on each so the CA reloads the template (4899).

-Restore puts the original values back, for the lab baseline.

Run on DC01 as Administrator.
#>

param(
    [string]$Mac,
    [switch]$Restore
)

$ErrorActionPreference = 'Stop'
$cfg = (Get-ADRootDSE).configurationNamingContext
$tplBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$CLIENT_AUTH = '1.3.6.1.5.5.7.3.2'
$ANY_PURPOSE = '2.5.29.37.0'
$CRA = '1.3.6.1.4.1.311.20.2.1'
$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s); Write-Host $s }

function Set-T {
    param([string]$Name, [hashtable]$Values)
    $dn = "CN=$Name,$tplBase"
    $t = [ADSI]"LDAP://$dn"
    $revBefore = [int64]$t.Properties['revision'].Value
    foreach ($k in $Values.Keys) {
        $t.Properties[$k].Value = $Values[$k]
        L ("  {0}.{1} = {2}" -f $Name, $k, (($Values[$k] -join ',')))
    }
    $t.Properties['revision'].Value = [int]($revBefore + 1)
    $t.SetInfo()
    L ("  {0}.revision {1} -> {2}" -f $Name, $revBefore, $revBefore + 1)
}

L "=== W3-12 remediation on $env:COMPUTERNAME at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') mode=$(if($Restore){'restore'}else{'fix'}) ==="
L ''

if ($Restore) {
    L '--- restoring the ESC1/ESC2/ESC3 template values ---'
    Set-T -Name 'ESC1-SAN' -Values @{ 'msPKI-Certificate-Name-Flag' = 0x1 }
    Set-T -Name 'ESC2-AnyPurpose' -Values @{
        'pKIExtendedKeyUsage' = @($ANY_PURPOSE)
        'msPKI-Certificate-Application-Policy' = @($ANY_PURPOSE)
    }
    Set-T -Name 'ESC3-Agent' -Values @{
        'pKIExtendedKeyUsage' = @($CRA)
        'msPKI-Certificate-Application-Policy' = @($CRA)
    }
} else {
    L '--- ESC1: remove EnrolleeSuppliesSubject from ESC1-SAN ---'
    Set-T -Name 'ESC1-SAN' -Values @{ 'msPKI-Certificate-Name-Flag' = 0x82000000 }

    L '--- ESC2: remove Any Purpose from ESC2-AnyPurpose ---'
    Set-T -Name 'ESC2-AnyPurpose' -Values @{
        'pKIExtendedKeyUsage' = @($CLIENT_AUTH)
        'msPKI-Certificate-Application-Policy' = @($CLIENT_AUTH)
    }

    L '--- ESC3: remove the Certificate Request Agent EKU from ESC3-Agent ---'
    Set-T -Name 'ESC3-Agent' -Values @{
        'pKIExtendedKeyUsage' = @($CLIENT_AUTH)
        'msPKI-Certificate-Application-Policy' = @($CLIENT_AUTH)
    }
}

L ''
L '--- resulting values ---'
foreach ($n in 'ESC1-SAN', 'ESC2-AnyPurpose', 'ESC3-Agent') {
    $o = Get-ADObject -Identity "CN=$n,$tplBase" -Properties 'msPKI-Certificate-Name-Flag',
        pKIExtendedKeyUsage, 'msPKI-Certificate-Application-Policy', revision
    L ("{0}: nameFlag=0x{1:X} eku={2} appPolicy={3} revision={4}" -f $n,
        [int64]$o.'msPKI-Certificate-Name-Flag', ($o.pKIExtendedKeyUsage -join ','),
        ($o.'msPKI-Certificate-Application-Policy' -join ','), $o.revision)
}

$file = if ($Restore) { 'C:\lab\export\W3-12-remediate-restore.txt' } else { 'C:\lab\export\W3-12-remediate.txt' }
$out | Set-Content -Path $file -Encoding UTF8
L 'RESULT: REMEDIATE_DONE'
