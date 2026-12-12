#!/usr/bin/env python3
"""Append an ACCESS_ALLOWED ACE to a self-relative CA security descriptor.

Usage: sd_add_ace.py <in.b64> <out.b64> <sid> <mask-hex> [ace-flags-hex]

The registry `Security` value under the CA configuration key is a
self-relative SD (MS-CSRA); this rebuilds owner/group/SACL/DACL in canonical
order, appends one allow ACE to the DACL and recomputes AclSize/AceCount and
the section offsets. Validated with the independent caacldiff parser.
"""
import base64
import struct
import sys

sys.path.insert(0, "/opt/adcs-lab/caacldiff")
from caacldiff.sd import find_sd_offset, parse_security_descriptor  # noqa: E402
from caacldiff.rights import decode_mask  # noqa: E402


def sid_bytes(text):
    parts = text.split("-")
    if parts[0] != "S":
        raise ValueError("not a SID: " + text)
    rev, auth, subs = int(parts[1]), int(parts[2]), [int(x) for x in parts[3:]]
    return bytes([rev, len(subs)]) + auth.to_bytes(6, "big") + b"".join(struct.pack("<I", s) for s in subs)


def sid_size(blob, off):
    return 8 + 4 * blob[off + 1]


def acl_size(blob, off):
    return struct.unpack_from("<H", blob, off + 2)[0]


def rebuild(blob, sid, mask, ace_flags):
    off, _parsed = find_sd_offset(blob)
    raw = blob[off:]
    _rev, _sbz, ctrl = struct.unpack_from("<BBH", raw, 0)
    oo, go, so, do = struct.unpack_from("<IIII", raw, 4)
    if not do:
        raise ValueError("descriptor has no DACL")
    owner = raw[oo:oo + sid_size(raw, oo)]
    group = raw[go:go + sid_size(raw, go)] if go else b""
    sacl = raw[so:so + acl_size(raw, so)] if so else b""
    dacl = bytearray(raw[do:do + acl_size(raw, do)])
    ace = struct.pack("<BBH", 0x00, ace_flags, 8 + len(sid)) + struct.pack("<I", mask) + sid
    dacl += ace
    struct.pack_into("<H", dacl, 2, len(dacl))
    struct.pack_into("<H", dacl, 4, struct.unpack_from("<H", dacl, 4)[0] + 1)
    ctrl |= 0x8000 | 0x0004
    pos = 20
    off_owner = pos if owner else 0
    pos += len(owner)
    off_group = pos if group else 0
    pos += len(group)
    off_sacl = pos if sacl else 0
    pos += len(sacl)
    off_dacl = pos
    header = struct.pack("<BBHIIII", 1, 0, ctrl, off_owner, off_group, off_sacl, off_dacl)
    return header + owner + group + sacl + bytes(dacl), off


def main():
    if len(sys.argv) < 5:
        print(__doc__)
        return 1
    src, dst, sid_text, mask_text = sys.argv[1:5]
    flags = int(sys.argv[5], 16) if len(sys.argv) > 5 else 0
    blob = base64.b64decode(open(src, "rb").read().strip())
    sid = sid_bytes(sid_text)
    mask = int(mask_text, 16)
    new, wrapper = rebuild(blob, sid, mask, flags)
    parsed = parse_security_descriptor(new)
    aces = parsed["dacl"]["aces"]
    print("wrapper_offset=%d ace_count=%d dacl_bytes=%d" % (wrapper, len(aces), parsed["dacl"]["size"]))
    last = aces[-1]
    print("added: type=%s flags=0x%02x rights=%s sid=%s" % (
        last["type"], last["ace_flags"], ", ".join(decode_mask(last["mask"])["rights"]), last["trustee_sid"]))
    open(dst, "wb").write(base64.b64encode(new))
    print("wrote %s (%d bytes -> %d bytes bs64)" % (dst, len(blob), len(new)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
