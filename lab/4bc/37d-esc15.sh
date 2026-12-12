#!/usr/bin/env bash
# 4bc/37d-esc15.sh - row 37 stage B/C: raw CSR with ESS on (control), then the
# DisableExtensionList remediation applied, verified and reverted. All outputs
# are written to files on the guest and pulled.
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh
OUT="$EVID/37-esc15"; mkdir -p "$OUT"
guard_branch esc-full "$DC01_NAME"

submit_raw() { # submit_raw <tag>
  local tag="$1"
  gc "$DC01_NAME" 200000 -Command "certreq -submit -f -config 'CA01.lab.local\LAB-CA01-CA' -attrib 'CertificateTemplate:ESC15-V1ESS' 'C:\lab\e15raw.der' 'C:\lab\e15-$tag.cer' > C:\lab\export\4bc-37-submit-$tag.txt 2>&1; ('RC=' + \$LASTEXITCODE + ' cer=' + (Test-Path \"C:\lab\e15-$tag.cer\")) | Add-Content C:\lab\export\4bc-37-submit-$tag.txt; if (Test-Path \"C:\lab\e15-$tag.cer\") { certutil -dump \"C:\lab\e15-$tag.cer\" | Select-String -Pattern 'Application Policies|Client Authentication|1.3.6.1.5.5.7.3.2|Request ID' | ForEach-Object { \$_.Line } | Out-File -Append C:\lab\export\4bc-37-submit-$tag.txt }" >/dev/null 2>&1
  pull "$DC01_NAME" "C:\\lab\\export\\4bc-37-submit-$tag.txt" "$OUT/rawcsr-$tag.txt"
  echo "--- $tag"; grep -av "^$" "$OUT/rawcsr-$tag.txt" | tail -6
}

log "ESS on: nameFlag=1 and a control raw-CSR submission"
gc "$DC01_NAME" 120000 -Command "& 'C:\lab\W3F-02-dc01-esc15-nameflag.ps1' -Action ess > C:\lab\export\4bc-37-ess-on.txt 2>&1" >/dev/null 2>&1
pull "$DC01_NAME" 'C:\lab\export\4bc-37-ess-on.txt' "$OUT/nameflag-ess-on.txt"
submit_raw ess-on

log "remediation state before (DisableExtensionList)"
gc "$CA01_NAME" 120000 -Command "certutil -getreg policy\DisableExtensionList > C:\lab\export\4bc-37-getreg-before.txt 2>&1; 'GETREG_RC=' + \$LASTEXITCODE | Add-Content C:\lab\export\4bc-37-getreg-before.txt" >/dev/null 2>&1
pull "$CA01_NAME" 'C:\lab\export\4bc-37-getreg-before.txt' "$OUT/getreg-before.txt"; tail -6 "$OUT/getreg-before.txt"

log "apply DisableExtensionList +1.3.6.1.4.1.311.21.10 and restart CertSvc"
gc "$CA01_NAME" 300000 -Command "certutil -setreg policy\DisableExtensionList +1.3.6.1.4.1.311.21.10 > C:\lab\export\4bc-37-setreg-on.txt 2>&1; Restart-Service CertSvc -Force; Start-Sleep 20; certutil -ping | Out-File -Append C:\lab\export\4bc-37-setreg-on.txt; certutil -getreg policy\DisableExtensionList | Out-File -Append C:\lab\export\4bc-37-setreg-on.txt" >/dev/null 2>&1
pull "$CA01_NAME" 'C:\lab\export\4bc-37-setreg-on.txt' "$OUT/setreg-on.txt"; tail -8 "$OUT/setreg-on.txt"
submit_raw remediation-on

log "revert: DisableExtensionList -1.3.6.1.4.1.311.21.10 and restart CertSvc"
gc "$CA01_NAME" 300000 -Command "certutil -setreg policy\DisableExtensionList -1.3.6.1.4.1.311.21.10 > C:\lab\export\4bc-37-setreg-off.txt 2>&1; Restart-Service CertSvc -Force; Start-Sleep 20; certutil -ping | Out-File -Append C:\lab\export\4bc-37-setreg-off.txt; certutil -getreg policy\DisableExtensionList | Out-File -Append C:\lab\export\4bc-37-setreg-off.txt" >/dev/null 2>&1
pull "$CA01_NAME" 'C:\lab\export\4bc-37-setreg-off.txt' "$OUT/setreg-off.txt"; tail -8 "$OUT/setreg-off.txt"
submit_raw reverted

log "final template and CA state"
gc "$DC01_NAME" 120000 -Command "\$config=(Get-ADRootDSE).ConfigurationNamingContext; \$dn=\"CN=ESC15-V1ESS,CN=Certificate Templates,CN=Public Key Services,CN=Services,\$config\"; \$t=Get-ADObject \$dn -Properties msPKI-Certificate-Application-Policy,msPKI-Certificate-Name-Flag; ('appPolicy=' + (\$t.'msPKI-Certificate-Application-Policy' -join ',') + ' nameFlag=' + \$t.'msPKI-Certificate-Name-Flag') | Set-Content 'C:\lab\export\4bc-37-state4.txt' -Encoding UTF8" >/dev/null 2>&1
pull "$DC01_NAME" 'C:\lab\export\4bc-37-state4.txt' "$OUT/state-template-final.txt"; cat "$OUT/state-template-final.txt"
log "ROW37D_DONE"
