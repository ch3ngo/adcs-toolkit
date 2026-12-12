#!/usr/bin/env python3
"""Forge a leaf directly under the lab root CA (CA key recovered from
certipy ca -backup). Shapes for rows 5 and 30:
  default       subject CN=Bob, ClientAuth, no SAN, no SID extension
  --sid S       add the .25.2 SID extension, no SAN
  --upn U       add a SAN UPN, no SID extension
Usage: forge_root_leaf.py <ca.pfx> <name> [--sid S] [--upn U] [--subject CN]
"""
import sys, datetime
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID, ObjectIdentifier
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12

SID_OID = ObjectIdentifier("1.3.6.1.4.1.311.25.2")
UPN_OID = ObjectIdentifier("1.3.6.1.4.1.311.20.2.3")
SMART = ExtendedKeyUsageOID.SMARTCARD_LOGON

def der_len(n):
    if n < 0x80: return bytes([n])
    b = n.to_bytes((n.bit_length()+7)//8, "big")
    return bytes([0x80|len(b)]) + b
def tlv(tag, body): return bytes([tag]) + der_len(len(body)) + body
def sid_ext(sid):
    inner = tlv(0x06, bytes.fromhex("2b060104018237190201")) + tlv(0xA0, tlv(0x04, sid.encode()))
    return tlv(0x30, tlv(0xA0, inner))

def parse_dn(dn):
    parts = []
    for rdn in dn.split(","):
        k, v = rdn.split("=", 1)
        parts.append(x509.NameAttribute(ObjectIdentifier(
            {"CN": "2.5.4.3", "OU": "2.5.4.11", "DC": "0.9.2342.19200300.100.1.25"}[k.strip()]),
            v.strip()))
    return x509.Name(parts)

def main():
    ca = pkcs12.load_key_and_certificates(open(sys.argv[1], "rb").read(), b"")
    ca_key, ca_cert = ca[0], ca[1]
    name = sys.argv[2]
    sid = upn = None; cn = "Bob"; dn = None
    a = sys.argv[3:]
    while a:
        k = a.pop(0)
        if k == "--sid": sid = a.pop(0)
        elif k == "--upn": upn = a.pop(0)
        elif k == "--subject": cn = a.pop(0)
        elif k == "--dn": dn = a.pop(0)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = parse_dn(dn) if dn else x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (x509.CertificateBuilder()
         .subject_name(subject)
         .issuer_name(ca_cert.subject)
         .public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(minutes=5))
         .not_valid_after(now + datetime.timedelta(days=365))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                          key_encipherment=False, data_encipherment=False, key_agreement=False,
                          key_cert_sign=False, crl_sign=False, encipher_only=False,
                          decipher_only=False), critical=True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH, SMART]), critical=False))
    b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    if upn:
        b = b.add_extension(x509.SubjectAlternativeName(
            [x509.OtherName(UPN_OID, tlv(0x0C, upn.encode()))]), critical=False)
    if sid:
        b = b.add_extension(x509.UnrecognizedExtension(SID_OID, sid_ext(sid)), critical=False)
    # the unpatched CA's own CRL is what a root-signed leaf needs
    b = b.add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
        full_name=[x509.UniformResourceIdentifier("http://ca01.lab.local/CertEnroll/LAB-CA01-CA.crl")],
        relative_name=None, reasons=None, crl_issuer=None)]), critical=False)
    leaf = b.sign(ca_key, hashes.SHA256())
    with open(f"{name}.pfx", "wb") as f:
        f.write(pkcs12.serialize_key_and_certificates(b"", key, leaf, [ca_cert],
                 serialization.NoEncryption()))
    with open(f"{name}.pem", "w") as f:
        f.write(leaf.public_bytes(serialization.Encoding.PEM).decode())
    print(f"wrote {name}.pfx subject=CN={cn} sid={sid} upn={upn} serial={leaf.serial_number:X}")

if __name__ == "__main__":
    main()
