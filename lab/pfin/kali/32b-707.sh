#!/bin/bash
# 32b-707.sh - ESC16 B side: User certificate with the list clear, then a real
# byte diff of the two DER encodings.
set -u
export PATH=$HOME/.local/bin:$HOME/cep/bin:$PATH; unset KRB5CCNAME
D=10.0.0.10; T=10.0.0.11
A=(-u alice@lab.local -p 'P@ssw0rd-alice' -dc-ip $D -ns $D)
say() { printf '\n[%s] ==== %s ====\n' "$(date +%H:%M:%S)" "$*"; }

say "0 request User with the list clear"
certipy req "${A[@]}" -target $T -ca LAB-CA01-CA -template User -out esc16-list-off 2>&1 | tee esc16-list-off-req.txt

say "1 shapes"
for n in esc16-list-on esc16-list-off; do
  certipy cert -pfx "$n.pfx" -nokey -out "$n.pem" >/dev/null 2>&1
  openssl x509 -in "$n.pem" -outform DER 2>/dev/null > "$n.der"
  echo "== $n" | tee -a esc16-shapes.txt
  openssl x509 -in "$n.pem" -noout -serial 2>&1 | tee -a esc16-shapes.txt
  if xxd -p "$n.der" | tr -d '\n' | grep -q 06092b0601040182371902; then echo "SID_EXT=PRESENT" | tee -a esc16-shapes.txt; else echo "SID_EXT=ABSENT" | tee -a esc16-shapes.txt; fi
done

say "2 byte diff (cmp -l: offset, octal bytes)"
cmp -l esc16-list-off.der esc16-list-on.der > esc16-cmp.txt 2>&1
echo "CMP_RC=$?" >> esc16-cmp.txt
head -40 esc16-cmp.txt | tee -a esc16-shapes.txt
wc -l esc16-cmp.txt | tee -a esc16-shapes.txt

say "3 TLV map of the differing region"
python3 - <<'PY' 2>&1 | tee esc16-tlv.txt
import sys
def walk(b, off=0, end=None, depth=0):
    end = len(b) if end is None else end
    while off < end:
        tag = b[off]
        if tag & 0x1f == 0x1f:
            i = off + 1
            while b[i] & 0x80: i += 1
            i += 1
            taglen = i - off
        else:
            i = off + 1; taglen = 1
        l = b[i]; i += 1
        if l & 0x80:
            n = l & 0x7f; l = int.from_bytes(b[i:i+n], "big"); i += n
        print(f"{'  '*depth}off={off:5d} tag=0x{tag:02x} len={l} hdr={i-off}")
        if tag & 0x20:
            walk(b, i, i+l, depth+1)
        off = i + l
for name in ("esc16-list-on.der", "esc16-list-off.der"):
    print("==", name); walk(open(name,"rb").read())
PY
head -60 esc16-tlv.txt

echo "RESULT: ROW32B_DONE"
