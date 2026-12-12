#!/usr/bin/env python3
"""4bc row 31: carol writes bob's altSecurityIdentities and mail over LDAPS.
Usage: pi.py <label>   (label only tags the output)"""
import sys
from ldap3 import Server, Connection, MODIFY_REPLACE, ALL

label = sys.argv[1] if len(sys.argv) > 1 else "run"
srv = Server("10.0.0.10", port=636, use_ssl=True, get_info=ALL)
c = Connection(srv, user="carol@lab.local", password="P@ssw0rd-carol", auto_bind=True)
print(f"label={label}")
print("bind:", c.result["description"])
dn = "CN=Bob,CN=Users,DC=lab,DC=local"
r1 = c.modify(dn, {"altSecurityIdentities": [(MODIFY_REPLACE, ["X509:<S>CN=PublicInfoTest"])]})
print("altSecurityIdentities:", r1, c.result["description"])
r2 = c.modify(dn, {"mail": [(MODIFY_REPLACE, ["pit@lab.local"])]})
print("mail                 :", r2, c.result["description"])
