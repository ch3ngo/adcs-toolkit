#!/usr/bin/env python3
"""4bc row 33: alice writes the lab.local zone dNSProperty values (binary) over
LDAPS. Values come from a JSON file: a list of hex strings.
Usage: dns_alice_write.py <values.json> <label>"""
import json
import sys
from ldap3 import Server, Connection, MODIFY_REPLACE, ALL

path, label = sys.argv[1], sys.argv[2]
vals = [bytes.fromhex(h) for h in json.load(open(path))]
srv = Server("10.0.0.10", port=636, use_ssl=True, get_info=ALL)
c = Connection(srv, user="alice@lab.local", password="P@ssw0rd-alice", auto_bind=True)
print(f"label={label} bind={c.result['description']} values={len(vals)}")
dn = "DC=lab.local,CN=MicrosoftDNS,DC=DomainDnsZones,DC=lab,DC=local"
ok = c.modify(dn, {"dNSProperty": [(MODIFY_REPLACE, vals)]})
print("modify dNSProperty:", ok, c.result["description"])
