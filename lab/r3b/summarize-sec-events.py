#!/usr/bin/env python3
"""Summarise the raw 4624/4768 export from an ESC6b Schannel window."""
import re
import sys
import xml.etree.ElementTree as ET


def events(path):
    txt = open(path, encoding='utf-8-sig', errors='replace').read()
    txt = re.sub(r'<!--.*?-->', '', txt, flags=re.S)
    txt = re.sub(r'<\?xml[^>]*\?>', '', txt)  # ToXml() adds a declaration per event
    txt = txt.replace(" xmlns='http://schemas.microsoft.com/windows/2004/02/mit/task'", '')
    txt = re.sub(r"\sxmlns=['\"][^'\"]+['\"]", '', txt)
    body = txt.split('<events', 1)[1]
    body = '<events' + body
    root = ET.fromstring(body)
    for ev in root.findall('Event'):
        eid = ev.findtext('./System/EventID')
        tc = ev.find('./System/TimeCreated')
        when = tc.get('SystemTime') if tc is not None else ''
        data = {d.get('Name'): (d.text or '') for d in ev.findall('./EventData/Data')}
        yield eid, when, data


def main(path):
    print(f'# security events: {path}')
    print('time_utc | id | account | logon_type | ip | pkg | process | cert_serial')
    counts = {}
    for eid, when, d in events(path):
        counts[eid] = counts.get(eid, 0) + 1
        if eid == '4624':
            print(' | '.join([
                when, '4624', d.get('TargetUserName', ''), d.get('LogonType', ''),
                d.get('IpAddress', ''), d.get('AuthenticationPackageName', ''),
                d.get('LogonProcessName', ''), d.get('CertificateSerialNumber', ''),
            ]))
        elif eid == '4768':
            print(' | '.join([
                when, '4768', d.get('TargetUserName', ''), '', d.get('IpAddress', ''),
                '', '', d.get('CertificateSerialNumber', d.get('CertificateThumbprint', '')),
            ]))
    print('# counts: ' + ', '.join(f'{k}={v}' for k, v in sorted(counts.items())))
    certfields = set()
    for _, _, d in events(path):
        certfields.update(k for k in d if 'Certificat' in k)
    print('# certificate-ish fields present: ' + (', '.join(sorted(certfields)) or 'none'))


if __name__ == '__main__':
    main(sys.argv[1])
