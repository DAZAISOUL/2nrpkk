import struct, sys
def pool(b, off):
    # ResStringPool_header at off
    typ, hs, size, sc, stc, flags, ss, sts = struct.unpack_from('<HHIIIIII', b, off)
    utf8 = bool(flags & 0x100)
    offs = struct.unpack_from('<%dI' % sc, b, off + hs)
    out = []
    base = off + ss
    for o in offs:
        p = base + o
        if utf8:
            n = b[p]; p += 1 if n < 0x80 else 2
            m = b[p]
            if m & 0x80: m = ((m & 0x7f) << 8) | b[p+1]; p += 2
            else: p += 1
            out.append(bytes(b[p:p+m]).decode('utf-8', 'replace'))
        else:
            n = struct.unpack_from('<H', b, p)[0]; p += 2
            if n & 0x8000: n = ((n & 0x7fff) << 16) | struct.unpack_from('<H', b, p)[0]; p += 2
            out.append(bytes(b[p:p+2*n]).decode('utf-16le', 'replace'))
    return out
def lookup(path, rid):
    b = open(path, 'rb').read()
    _, hs, _, pc = struct.unpack_from('<HHII', b, 0)
    o = hs
    gp = None
    while o < len(b):
        t, h, s = struct.unpack_from('<HHI', b, o)
        if t == 0x0001: gp = pool(b, o)
        elif t == 0x0200:
            pid = struct.unpack_from('<I', b, o+8)[0]
            tsp, ksp = struct.unpack_from('<I', b, o+0x10c)[0], struct.unpack_from('<I', b, o+0x114)[0]
            keys = pool(b, o + ksp)
            if pid == rid >> 24:
                po = o + h
                while po < o + s:
                    t2, h2, s2 = struct.unpack_from('<HHI', b, po)
                    if t2 == 0x0201:
                        tid = b[po+8]
                        if tid == (rid >> 16) & 0xff:
                            ec = struct.unpack_from('<I', b, po+12)[0]
                            es = struct.unpack_from('<I', b, po+16)[0]
                            cfgsz = struct.unpack_from('<I', b, po+20)[0]
                            cfg = bytes(b[po+20:po+20+cfgsz])
                            idx = rid & 0xffff
                            if idx < ec:
                                eo = struct.unpack_from('<I', b, po + h2 + 4*idx)[0]
                                if eo != 0xffffffff:
                                    ep = po + es + eo
                                    esz, fl, key = struct.unpack_from('<HHI', b, ep)
                                    vs, r0, dt, dv = struct.unpack_from('<HBBI', b, ep+8)
                                    val = gp[dv] if dt == 3 else (dt, dv)
                                    print('cfg=%s key=%s value=%r' % (cfg[4:12].hex(), keys[key], val))
                    po += s2
        o += s
if __name__ == '__main__':
    for r in sys.argv[2:]: print(r); lookup(sys.argv[1], int(r))
