#!/usr/bin/env bash
# W3 patched comparison: authenticate the same certificates against DC01 707
# under each StrongCertificateBindingEnforcement state.
set -u
STATE="${1:?state label}"
DC=10.0.0.10
WORK="$HOME/w3/patched-$STATE"
rm -rf "$WORK"; mkdir -p "$WORK"; cd "$WORK" || exit 1

declare -A CERTS=(
  [a_upn_only]="$HOME/w3/esc1-escfull/a-upn.pfx"
  [b_upn_plus_sid]="$HOME/w3/esc1-escfull/b-upn-sid.pfx"
  [c_sid_url_only]="$HOME/w3/esc1-escfull/c-sidonly.pfx"
  [d_dns_dc01]="$HOME/w3/esc1-escfull/d-dns-dc01.pfx"
  [q1_forged_san_admin_sid_alice]="$HOME/w3/openq/q1b"
)

echo "### patched comparison state=$STATE, $(date -u '+%Y-%m-%dT%H:%M:%SZ') UTC"
for name in a_upn_only b_upn_plus_sid c_sid_url_only d_dns_dc01 q1_forged_san_admin_sid_alice; do
  pfx="${CERTS[$name]}"
  echo
  echo "==================================================================="
  echo "### $name"
  echo "\$ certipy auth -pfx $(basename "$pfx") -dc-ip $DC"
  echo "-------------------------------------------------------------------"
  rm -f ./*.ccache
  case "$name" in
    c_sid_url_only)
      certipy auth -pfx "$pfx" -username administrator -domain lab.local -dc-ip "$DC" -ns "$DC" 2>&1 | tail -12
      ;;
    *)
      certipy auth -pfx "$pfx" -dc-ip "$DC" -ns "$DC" 2>&1 | tail -12
      ;;
  esac
  echo
done
