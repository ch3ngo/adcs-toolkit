#!/usr/bin/env bash
# 4bc/37f-esc15.sh - row 37 stage C3: the DisableExtensionList on/off cells
# with the template Application Policy list empty (the ESC15 precondition),
# then the template list restored to Server Authentication.
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh
OUT="$EVID/37-esc15"; mkdir -p "$OUT"
guard_branch esc-full "$DC01_NAME"

log "clear the template Application Policy list (ESC15 precondition)"
gc "$DC01_NAME" 120000 -Command "\$config=(Get-ADRootDSE).ConfigurationNamingContext; \$dn=\"CN=ESC15-V1ESS,CN=Certificate Templates,CN=Public Key Services,CN=Services,\$config\"; Set-ADObject \$dn -Clear 'msPKI-Certificate-Application-Policy'; ('appPolicy=' + ((Get-ADObject \$dn -Properties msPKI-Certificate-Application-Policy).'msPKI-Certificate-Application-Policy' -join ',')) | Set-Content 'C:\lab\export\4bc-37-pre.txt' -Encoding UTF8" >/dev/null 2>&1
pull "$DC01_NAME" 'C:\lab\export\4bc-37-pre.txt' "$OUT/state-pre-remediation.txt"; cat "$OUT/state-pre-remediation.txt"

log "cell 1: OID enabled in DisableExtensionList"
gc "$CA01_NAME" 300000 -Command "certutil -setreg policy\DisableExtensionList +1.3.6.1.4.1.311.21.10 > C:\lab\export\4bc-37-on3.txt 2>&1; Restart-Service CertSvc -Force; Start-Sleep 20; certutil -ping >> C:\lab\export\4bc-37-on3.txt; certutil -getreg policy\DisableExtensionList >> C:\lab\export\4bc-37-on3.txt" >/dev/null 2>&1
pull "$CA01_NAME" 'C:\lab\export\4bc-37-on3.txt' "$OUT/setreg-on3.txt"
gc "$DC01_NAME" 200000 -Command "certreq -submit -f -config 'CA01.lab.local\LAB-CA01-CA' -attrib 'CertificateTemplate:ESC15-V1ESS' 'C:\lab\e15raw.der' 'C:\lab\e15-on3.cer' > C:\lab\export\4bc-37-on3-cer.txt 2>&1; ('RC=' + \$LASTEXITCODE + ' cer=' + (Test-Path 'C:\lab\e15-on3.cer')) | Add-Content C:\lab\export\4bc-37-on3-cer.txt; certutil -dump 'C:\lab\e15-on3.cer' >> C:\lab\export\4bc-37-on3-cer.txt 2>&1" >/dev/null 2>&1
pull "$DC01_NAME" 'C:\lab\export\4bc-37-on3-cer.txt' "$OUT/cer-on3.txt"
iconv -f UTF-16LE -t UTF-8 "$OUT/cer-on3.txt" 2>/dev/null > "$OUT/cer-on3.utf8.txt" || cp "$OUT/cer-on3.txt" "$OUT/cer-on3.utf8.txt"
grep -a "RequestId\|RC=" "$OUT/cer-on3.utf8.txt" | head -3
echo "Application Policies present: $(grep -ac 'Application Policies' "$OUT/cer-on3.utf8.txt")"; grep -aA3 "Application Policies" "$OUT/cer-on3.utf8.txt" | head -6

log "cell 2: OID removed again"
gc "$CA01_NAME" 300000 -Command "certutil -setreg policy\DisableExtensionList -1.3.6.1.4.1.311.21.10 > C:\lab\export\4bc-37-off3.txt 2>&1; Restart-Service CertSvc -Force; Start-Sleep 20; certutil -ping >> C:\lab\export\4bc-37-off3.txt; certutil -getreg policy\DisableExtensionList >> C:\lab\export\4bc-37-off3.txt" >/dev/null 2>&1
pull "$CA01_NAME" 'C:\lab\export\4bc-37-off3.txt' "$OUT/setreg-off3.txt"
gc "$DC01_NAME" 200000 -Command "certreq -submit -f -config 'CA01.lab.local\LAB-CA01-CA' -attrib 'CertificateTemplate:ESC15-V1ESS' 'C:\lab\e15raw.der' 'C:\lab\e15-off3.cer' > C:\lab\export\4bc-37-off3-cer.txt 2>&1; ('RC=' + \$LASTEXITCODE + ' cer=' + (Test-Path 'C:\lab\e15-off3.cer')) | Add-Content C:\lab\export\4bc-37-off3-cer.txt; certutil -dump 'C:\lab\e15-off3.cer' >> C:\lab\export\4bc-37-off3-cer.txt 2>&1" >/dev/null 2>&1
pull "$DC01_NAME" 'C:\lab\export\4bc-37-off3-cer.txt' "$OUT/cer-off3.txt"
iconv -f UTF-16LE -t UTF-8 "$OUT/cer-off3.txt" 2>/dev/null > "$OUT/cer-off3.utf8.txt" || cp "$OUT/cer-off3.txt" "$OUT/cer-off3.utf8.txt"
grep -a "RequestId\|RC=" "$OUT/cer-off3.utf8.txt" | head -3
echo "Client Auth present: $(grep -ac 'Client Authentication (1.3.6.1.5.5.7.3.2)\|1.3.6.1.5.5.7.3.2' "$OUT/cer-off3.utf8.txt")"; grep -aA4 "Application Policies" "$OUT/cer-off3.utf8.txt" | head -8

log "restore template Application Policy list to Server Authentication"
gc "$DC01_NAME" 120000 -Command "\$config=(Get-ADRootDSE).ConfigurationNamingContext; \$dn=\"CN=ESC15-V1ESS,CN=Certificate Templates,CN=Public Key Services,CN=Services,\$config\"; Set-ADObject \$dn -Replace @{'msPKI-Certificate-Application-Policy'=@('1.3.6.1.5.5.7.3.1')}; \$t=Get-ADObject \$dn -Properties msPKI-Certificate-Application-Policy,msPKI-Certificate-Name-Flag; ('appPolicy=' + (\$t.'msPKI-Certificate-Application-Policy' -join ',') + ' nameFlag=' + \$t.'msPKI-Certificate-Name-Flag') | Set-Content 'C:\lab\export\4bc-37-post.txt' -Encoding UTF8" >/dev/null 2>&1
pull "$DC01_NAME" 'C:\lab\export\4bc-37-post.txt' "$OUT/state-template-post.txt"; cat "$OUT/state-template-post.txt"
log "ROW37F_DONE"
