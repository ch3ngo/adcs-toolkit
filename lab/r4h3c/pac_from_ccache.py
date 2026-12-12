#!/usr/bin/env python3
"""pac_from_ccache.py - decrypt a ccache TGT's PAC with the krbtgt key and
dump the Kerberos validation info (group list).

Usage: pac_from_ccache.py <ccache> <krbtgt-aes256-hex>
"""
import sys

from pyasn1.codec.der import decoder
from impacket.krb5.asn1 import EncTicketPart, AD_IF_RELEVANT, Ticket as TicketAsn1
from impacket.krb5.ccache import CCache
from impacket.krb5.crypto import Key, _enctype_table
from impacket.krb5.pac import PACTYPE, PAC_INFO_BUFFER, TypeSerialization1, KERB_VALIDATION_INFO


def main():
    ccache_path, key_hex = sys.argv[1], sys.argv[2]
    ccache = CCache.loadFile(ccache_path)
    cred = ccache.credentials[-1]
    print("credential=%s" % cred.getServerPrincipal())
    raw = cred.ticket.getData()
    if raw and raw[0] != 0x61 and len(raw) > 4 and raw[4] == 0x61:
        raw = raw[4:]  # ccache stores a 4-byte length prefix before the ticket
    ticket_asn1 = decoder.decode(raw, asn1Spec=TicketAsn1())[0]
    etype = int(ticket_asn1["enc-part"]["etype"])
    cipher = _enctype_table[etype]
    key = Key(etype, bytes.fromhex(key_hex))
    plain = cipher.decrypt(key, 2, ticket_asn1["enc-part"]["cipher"].asOctets())
    print("ticket_etype=%d" % etype)
    enc_ticket = decoder.decode(plain, asn1Spec=EncTicketPart())[0]
    ad_if_relevant = decoder.decode(enc_ticket["authorization-data"][0]["ad-data"],
                                   asn1Spec=AD_IF_RELEVANT())[0]
    pac_type = PACTYPE(ad_if_relevant[0]["ad-data"].asOctets())
    buff = pac_type["Buffers"]
    for _ in range(pac_type["cBuffers"]):
        info = PAC_INFO_BUFFER(buff)
        data = pac_type["Buffers"][info["Offset"] - 8:][:info["cbBufferSize"]]
        if info["ulType"] == 1:
            type1 = TypeSerialization1(data)
            newdata = data[len(type1) + 4:]
            kerb = KERB_VALIDATION_INFO()
            kerb.fromString(newdata)
            kerb.fromStringReferents(newdata[len(kerb.getData()):])
            kerb.dump()
            print()
        buff = buff[len(info):]


if __name__ == "__main__":
    main()
