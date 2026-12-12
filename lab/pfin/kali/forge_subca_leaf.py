#!/usr/bin/env python3
"""Forge a leaf under the ESC7 SubCA, with an AIA to the SubCA and a CDP to a
CRL that the SubCA signs. Two shapes:
  --sid <SID>   SID security extension only, no SAN (strong mapping carrier)
  --upn <UPN>   SAN UPN only, no SID extension (weak mapping carrier)
Usage: forge_subca_leaf.py <subca.pfx> <root.pfx> <name> [--sid S] [--upn U]
"""
import sys, datetime
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID, ObjectIdentifier
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12

SID_OID = ObjectIdentifier("1.3.6.1.4.1.311.25.2")
SID_SUB_OID = "1.3.6.1.4.1.311.25.2.1"
UPN_OID = ObjectIdentifier("1.3.6.1.4.1.311.20.2.3")
SMART = ExtendedKeyUsageOID.SMARTCARD_LOGON

def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b

def tlv(tag, body):
    return bytes([tag]) + der_len(len(body)) + body

def sid_extension_value(sid):
    oid_body = bytes.fromhex("2b060104018237190201")  # 1.3.6.1.4.1.311.25.2.1
    inner = tlv(0x06, oid_body) + tlv(0xA0, tlv(0x04, sid.encode("ascii")))
    return tlv(0x30, tlv(0xA0, inner))

def load_pfx(path):
    with open(path, "rb") as f:
        return pkcs12.load_key_and_certificates(f.read(), b"")

def main():
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    subca = load_pfx(sys.argv[1])
    root = load_pfx(sys.argv[2])
    name = sys.argv[3]
    sid = upn = None
    a = sys.argv[4:]
    while a:
        k = a.pop(0)
        if k == "--sid": sid = a.pop(0)
        elif k == "--upn": upn = a.pop(0)
    subca_cert, subca_key = subca[1], subca[0]
    root_cert = root[1]
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Administrator")])
    b = (x509.CertificateBuilder()
         .subject_name(subject)
         .issuer_name(subca_cert.subject)
         .public_key(leaf_key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(minutes=5))
         .not_valid_after(now + datetime.timedelta(days=365))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                      key_encipherment=False, data_encipherment=False,
                                      key_agreement=False, key_cert_sign=False,
                                      crl_sign=False, encipher_only=False,
                                      decipher_only=False), critical=True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH, SMART]),
                        critical=False))
    if upn:
        b = b.add_extension(x509.SubjectAlternativeName(
            [x509.OtherName(UPN_OID, tlv(0x0C, upn.encode("utf-8")))]), critical=False)
    if sid:
        b = b.add_extension(x509.UnrecognizedExtension(SID_OID, sid_extension_value(sid)),
                            critical=False)
    b = b.add_extension(x509.AuthorityInformationAccess([
        x509.AccessDescription(x509.oid.AuthorityInformationAccessOID.CA_ISSUERS,
                               x509.UniformResourceIdentifier(
                                   "http://10.0.0.50:8083/subca.crt"))]), critical=False)
    b = b.add_extension(x509.CRLDistributionPoints([
        x509.DistributionPoint(
            full_name=[x509.UniformResourceIdentifier("http://10.0.0.50:8083/ca.crl")],
            relative_name=None, reasons=None, crl_issuer=None)]), critical=False)
    leaf = b.sign(subca_key, hashes.SHA256())
    with open(f"{name}.pfx", "wb") as f:
        f.write(pkcs12.serialize_key_and_certificates(
            b"", leaf_key, leaf, [subca_cert, root_cert],
            serialization.NoEncryption()))
    with open(f"{name}.pem", "w") as f:
        f.write(leaf.public_bytes(serialization.Encoding.PEM).decode())
    print(f"wrote {name}.pfx subject=CN=Administrator sid={sid} upn={upn} "
          f"serial={leaf.serial_number:X}")

    # SubCA-signed CRL with no revoked entries, served over HTTP.
    crl = (x509.CertificateRevocationListBuilder()
           .issuer_name(subca_cert.subject)
           .last_update(now - datetime.timedelta(minutes=5))
           .next_update(now + datetime.timedelta(days=30))
           .sign(subca_key, hashes.SHA256()))
    with open("ca.crl", "wb") as f:
        f.write(crl.public_bytes(serialization.Encoding.DER))
    with open("subca.crt", "wb") as f:
        f.write(subca_cert.public_bytes(serialization.Encoding.PEM))
    print("wrote ca.crl (SubCA-signed) and subca.crt")
    return 0

if __name__ == "__main__":
    sys.exit(main())
