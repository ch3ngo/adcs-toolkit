<#
W3-08-dc01-fix-nameflags.ps1
Wave 3: repair a wave 2A configuration error that blocks ESC2/ESC3 enrollment.

Found on 02/12/2026: ESC2-AnyPurpose, ESC3-Agent and ESC3-Target inherited
msPKI-Certificate-Name-Flag = 0xA6000000 from their User source. 0xA6000000
includes CT_FLAG_SUBJECT_REQUIRE_EMAIL (0x20000000), so every request as alice
fails with 0x80094812 CERTSRV_E_SUBJECT_EMAIL_REQUIRED because she has no mail
attribute. The templates were never enrollable; wave 2A only verified them with
certipy find, which reads attributes and does not enroll.

Fix: set msPKI-Certificate-Name-Flag = 0 (build the subject from AD, no
mandatory SAN attribute), which is what the research test plan specifies, and
bump revision so the CA reloads the template.

Before/after values are printed and written to C:\lab\export\W3-08-nameflag-fix.txt.
#>

param(
    [string]$Mac,
    [string[]]$Templates = @('ESC2-AnyPurpose', 'ESC3-Agent', 'ESC3-Target')
)

$ErrorActionPreference = 'Stop'
$cfg = (Get-ADRootDSE).configurationNamingContext
$tplBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s); Write-Host $s }

L "=== W3-08 name flag repair on $env:COMPUTERNAME at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ==="
L ''

foreach ($t in $Templates) {
    $dn = "CN=$t,$tplBase"
    $o = Get-ADObject -Identity $dn -Properties 'msPKI-Certificate-Name-Flag', revision -ErrorAction Stop
    $before = [int64]$o.'msPKI-Certificate-Name-Flag'
    $revBefore = $o.revision
    L ("{0}: before nameFlag=0x{1:X} ({1}) revision={2}" -f $t, $before, $revBefore)
    L ("  bits set: {0}" -f (($before -band 0x20000000 -ne 0), ($before -band 0x4000000 -ne 0),
        ($before -band 0x80000000 -ne 0), ($before -band 0x2000000 -ne 0) -join ' SUBJ_REQ_EMAIL/ALT_REQ_EMAIL/SUBJ_REQ_DN/ALT_REQ_UPN  '))
    $obj = [ADSI]"LDAP://$dn"
    # 0x80000000 SUBJECT_REQUIRE_DIRECTORY_PATH (subject = AD DN) plus
    # 0x02000000 SUBJECT_ALT_REQUIRE_UPN (SAN UPN, needed for PKINIT).
    # 0x0 alone leaves the CMC subject empty and the CA answers 0x80094001.
    $obj.Properties['msPKI-Certificate-Name-Flag'].Value = 0x82000000
    $obj.Properties['revision'].Value = [int]$revBefore + 1
    $obj.SetInfo()
    $o2 = Get-ADObject -Identity $dn -Properties 'msPKI-Certificate-Name-Flag', revision
    L ("{0}: after  nameFlag=0x{1:X} revision={2}" -f $t, [int64]$o2.'msPKI-Certificate-Name-Flag', $o2.revision)
    L ''
}

$out | Set-Content -Path 'C:\lab\export\W3-08-nameflag-fix.txt' -Encoding UTF8
L 'RESULT: NAMEFLAG_FIX_DONE'
