# sidext

Decode and compare the AD CS strong-certificate-binding SID extension,
`szOID_NTDS_CA_SECURITY_EXT` (`1.3.6.1.4.1.311.25.2`). Read-only, offline, no
lab required.

## Usage

```bash
# from the repository root
PYTHONPATH=tools python3 -m sidext decode  <cert.pfx> [--password PW]
PYTHONPATH=tools python3 -m sidext compare <a.pfx> <b.pfx> \
    [--password-a PW] [--password-b PW]
```

`decode` prints the subject, the extension's ASN.1 tree and the SID string.
`compare` compares the two extension values byte for byte and prints the first
differing offset; it exits 0 on a match and 1 on a difference. Both accept PEM,
DER and PFX/P12. The decoder also recognises the legacy bare-OCTET-STRING
shape, so an old artifact can be identified as wrong instead of merely
unreadable.

Run the tests with:

```bash
python3 -m pytest -q sidext/tests
```

## The CA format (ground truth)

The reference is a real enterprise-CA certificate, not a forged one:
`evidence/02-config/2C/patched-0707/alice.pfx` (lab notes, not published), Request 34, issued by
`LAB-CA01-CA` on 20348.707. Its extension value is 65 bytes:

```
303fa03d060a2b060104018237190201a02f042d
532d312d352d32312d323137383935353637302d31353335303536383835
2d3730383930343337362d31313033
```

which decodes to:

```
SEQUENCE {                                     -- GeneralNames
  [0] {                                        -- otherName
    OBJECT IDENTIFIER 1.3.6.1.4.1.311.25.2.1
    [0] {                                      -- explicit value
      OCTET STRING "S-1-5-21-1111111111-2222222222-3333333333-1103"
    }
  }
}
```

The extension is non-critical. Microsoft's KB5014754 describes the extension
as the "new SID extension" that the KDC validates, and event 4149 as the
"SID contained in the new extension does not match the user's SID" case; the
same KB states that enterprise CAs add OID `1.3.6.1.4.1.311.25.2` to
certificates issued from online templates after the May 2022 update. The KB
does not spell out the ASN.1, so the byte layout above comes from the
CA-issued certificate itself.

## Findings

### mockksp `Invoke-Esc12Demo.ps1`

The version at `HEAD` (commit `526461a6`) wrote the extension value as a bare
DER OCTET STRING over the binary SID:

```
041c0105000000000005150000009639e081f51b7f5bb805412af4010000
```

That is 30 bytes, has no `otherName`, no `.25.2.1` OID and no ASCII SID, and
does not match the CA. `evidence/03-attacks/esc12/forged-Administrator-1122334455667788.pfx` (lab notes, not published)
still carries this old shape.

The checked-out working tree already contains the fix: the script now resolves
the domain SID, encodes the ASCII `S-1-5-...` string, and builds the exact
nested structure above (`Get-DerLength` / `New-DerTlv` / `$sidSeq`). The four
builder lines were executed under PowerShell 7 with the reference SID and
produced the reference bytes above exactly. The script also passes an AST
parse. No further code change was needed in this pass; the fix was uncommitted
when this item was picked up.

### certipy-ext `forge`

`Forge.create_sid_extension()` in `src/certipy/commands/forge.py` already
builds the same structure with pyasn1:

```python
asn1x509.GeneralNames([
    asn1x509.GeneralName({"other_name": asn1x509.AnotherName({
        "type_id": OID_NTDS_OBJECTSID,
        "value": asn1x509.OctetString(sid_value).retag({"explicit": 0}),
    })})
])
```

Its output is byte-identical to the CA certificate apart from the SID value and
the resulting length byte. `evidence/03-attacks/esc6/kali/esc6/forge-sid-admin.pfx` (lab notes, not published)
decodes to the same tag skeleton with the `.25.2.1` OID and an ASCII SID, so
there was no encoding bug to fix and no patch 0010 was needed. A regression
test was added in the certipy-ext fork (see Certipy PRs #396-#398); it pins the
exact reference bytes and the no-SID case. The upstream implementation this
matches is `certipy/commands/forge.py` in `ly4k/Certipy` (function
`create_sid_extension`).

## Why the 20348.587 DC accepted the wrong encoding

It did not have to parse it. On that build the KDC runs with
`StrongCertificateBindingEnforcement` in compatibility mode, where a
certificate that can only be weakly mapped is still accepted (with a warning)
and a missing or unparseable SID extension is treated as absent. A bare
OCTET STRING is not the `otherName` structure, so the KDC saw no usable SID
extension and fell back to the weak mapping; the forged certificate still
worked. In other words, the 587 DC's acceptance was not evidence that the
encoding was correct, only that the check was not enforcing. The definitive
test is a patched DC with `StrongCertificateBindingEnforcement = 2`, which
requires either a valid extension or another strong mapping.

## Pending lab verification

1. Re-run ESC12 as alice after the rollback and decode the new `.pfx`; expect
   the 65-byte CA shape and the alice SID, then confirm PKINIT.
2. On a patched DC (20348.707 or later) with `StrongCertificateBindingEnforcement = 2`,
   present the old binary-SID certificate (expect rejection, KDC event 39/41)
   and the fixed `otherName` certificate (expect a TGT). This is the live proof
   that the KDC parses `.25.2.1` and enforces it.
3. Compare a fresh certificate from the patched CA branch byte for byte with
   the reference using `sidext compare`.

## References

- Microsoft, KB5014754 "Certificate-based authentication changes on Windows
  domain controllers":
  https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16
  (sections "Users SID does not match Certificate SID", "Enterprise
  Certificate Authorities" and "Key Distribution Center (KDC) registry key").
- Certipy upstream, `certipy/commands/forge.py`, `Forge.create_sid_extension`:
  https://github.com/ly4k/Certipy/blob/main/certipy/commands/forge.py
- Local ground truth: `evidence/02-config/2C/patched-0707/alice.pfx` and
  `evidence/02-config/2C/patched-0707/item40-sid-extension-format.txt`
  (lab notes, not published).
