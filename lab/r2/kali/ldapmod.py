#!/usr/bin/env python3
"""r2 LDAP helper for the lab.local R2 block.

Actions:
  show-ntauth                       print cACertificate count and subjects
  add-ca  <der>                     add a CA cert (DER) to CN=NTAuthCertificates
  del-ca  <der>                     remove it
  publish-template <name>           add <name> to certificateTemplates on the
                                    pKIEnrollmentService object
  unpublish-template <name>         remove it
  show-templates                    print certificateTemplates
Binds with NTLM as the given user (default bob).
"""
import argparse, sys
from ldap3 import Server, Connection, NTLM, ALL
from ldap3.core.exceptions import LDAPException

DC = "10.0.0.10"
BASE = "DC=lab,DC=local"
CFG = f"CN=Configuration,{BASE}"
NTAUTH = f"CN=NTAuthCertificates,CN=Public Key Services,CN=Services,{CFG}"
CA_OBJ = f"CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,{CFG}"


def conn(user, password):
    s = Server(DC, get_info=ALL)
    c = Connection(s, user=f"LAB\\{user}", password=password, authentication=NTLM, auto_bind=True)
    return c


def get_values(c, dn, attr):
    c.search(dn, "(objectClass=*)", attributes=[attr], search_scope="BASE")
    if not c.entries:
        raise SystemExit(f"no entry {dn}")
    v = c.entries[0][attr].values
    return list(v)


def show_ntauth(c):
    vals = get_values(c, NTAUTH, "cACertificate")
    print(f"NTAuthCertificates cACertificate count: {len(vals)}")
    from cryptography import x509
    for v in vals:
        try:
            cert = x509.load_der_x509_certificate(bytes(v))
            print(f"  subject={cert.subject.rfc4514_string()} notAfter={cert.not_valid_after_utc:%d/%m/%Y}")
        except Exception as e:
            print(f"  (unparsed {len(bytes(v))} bytes: {e})")


def add_ca(c, path):
    der = open(path, "rb").read()
    vals = get_values(c, NTAUTH, "cACertificate")
    if any(bytes(v) == der for v in vals):
        print("already present")
        return
    c.modify(NTAUTH, {"cACertificate": [("MODIFY_ADD", [der])]})
    print(f"modify add result={c.result['result']} description={c.result['description']}")
    show_ntauth(c)


def del_ca(c, path):
    der = open(path, "rb").read()
    c.modify(NTAUTH, {"cACertificate": [("MODIFY_DELETE", [der])]})
    print(f"modify delete result={c.result['result']} description={c.result['description']}")
    show_ntauth(c)


def publish(c, name, add=True):
    vals = [str(v) for v in get_values(c, CA_OBJ, "certificateTemplates")]
    print(f"before ({len(vals)}): {', '.join(sorted(vals))}")
    if add and name not in vals:
        vals.append(name)
    if not add:
        vals = [v for v in vals if v != name]
    c.modify(CA_OBJ, {"certificateTemplates": [("MODIFY_REPLACE", vals)]})
    print(f"modify result={c.result['result']} description={c.result['description']}")
    print(f"after ({len(vals)}): {', '.join(sorted(vals))}")


def show_templates(c):
    vals = [str(v) for v in get_values(c, CA_OBJ, "certificateTemplates")]
    print(f"certificateTemplates ({len(vals)}):")
    for v in sorted(vals):
        print(f"  {v}")


p = argparse.ArgumentParser()
p.add_argument("action")
p.add_argument("arg", nargs="?")
p.add_argument("--user", default="bob")
p.add_argument("--password", default="P@ssw0rd-bob")
a = p.parse_args()

c = conn(a.user, a.password)
if a.action == "show-ntauth":
    show_ntauth(c)
elif a.action == "add-ca":
    add_ca(c, a.arg)
elif a.action == "del-ca":
    del_ca(c, a.arg)
elif a.action == "publish-template":
    publish(c, a.arg, True)
elif a.action == "unpublish-template":
    publish(c, a.arg, False)
elif a.action == "show-templates":
    show_templates(c)
else:
    raise SystemExit("unknown action")
c.unbind()
