#!/usr/bin/env python3
"""parse-sid-ext.py - dump the certificate extensions of a cert/PFX, with a
structural decode of 1.3.6.1.4.1.311.25.2 (szOID_NTDS_CA_SECURITY_EXT).

Usage: parse-sid-ext.py <file> [password]
Accepts .pfx/.p12 (password optional), PEM or DER certificates.
Prints one line per extension (oid critical len hex-prefix) and a TLV walk for
the SID extension so the CA format and a forged format can be compared byte by
byte.

Lab tool for the lab.local AD CS series. Read-only.
"""
import sys
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12, Encoding

SID_OID = "1.3.6.1.4.1.311.25.2"

def walk(buf, off, end, depth, out):
    while off < end:
        tag = buf[off]; off += 1
        cls = tag >> 6; cons = (tag >> 5) & 1; num = tag & 0x1F
        if num == 0x1F:
            num = 0; b = buf[off]; off += 1
            while b & 0x80:
                num = (num << 7) | (b & 0x7F); b = buf[off]; off += 1
            num = (num << 7) | b
        if off >= end: return
        l = buf[off]; off += 1
        if l & 0x80:
            n = l & 0x7F; l = int.from_bytes(buf[off:off+n], "big"); off += n
        tagtxt = ["UNIV","APPL","CTX","PRIV"][cls]
        val = buf[off:off+l]
        extra = ""
        if cls == 0 and num == 6:  # OID
            try:
                extra = " OID=" + x509.ObjectIdentifier(val.dotted_string if hasattr(val,'dotted_string') else "").dotted_string
            except Exception:
                pass
            try:
                # decode OID content
                first = val[0]; parts = [first // 40, first % 40]; v = 0
                for b in val[1:]:
                    v = (v << 7) | (b & 0x7F)
                    if not b & 0x80: parts.append(v); v = 0
                extra = " OID=" + ".".join(str(p) for p in parts)
            except Exception: pass
        elif cls == 0 and num in (12, 19, 20, 22, 30, 4):
            try: extra = " " + repr(val.decode("utf-8", "replace"))
            except Exception: extra = " " + val.hex()
        out.append("  " * depth + f"{tagtxt}[{num}] len={l}{extra} hex={val.hex()}")
        if cons:
            walk(buf, off, off + l, depth + 1, out)
        off += l

def show_cert(cert, label):
    print(f"=== {label}: subject={cert.subject.rfc4514_string()} serial={cert.serial_number:x}")
    for ext in cert.extensions:
        v = ext.value
        if isinstance(v, x509.UnrecognizedExtension):
            raw = v.value
        else:
            # re-encode common ones is not needed here
            raw = b""
        print(f"ext oid={ext.oid.dotted_string} critical={ext.critical} len={len(raw)} prefix={raw[:24].hex()}")
        if ext.oid.dotted_string == SID_OID:
            print("--- SID extension TLV walk ---")
            out = []
            walk(raw, 0, len(raw), 1, out)
            print("\n".join(out))

def main():
    path = sys.argv[1]
    pw = sys.argv[2].encode() if len(sys.argv) > 2 else b""
    data = open(path, "rb").read()
    certs = []
    if path.lower().endswith((".pfx", ".p12")):
        _, cert, chain = pkcs12.load_key_and_certificates(data, pw)
        if cert: certs.append(cert)
        if chain: certs.extend(chain)
    else:
        if b"-----BEGIN" in data:
            certs.append(x509.load_pem_x509_certificate(data))
        else:
            certs.append(x509.load_der_x509_certificate(data))
    for i, c in enumerate(certs):
        show_cert(c, f"{path}#{i}")

if __name__ == "__main__":
    main()
