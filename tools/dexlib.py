import struct, sys, zlib, hashlib

def uleb(b, o):
    r = 0; s = 0
    while True:
        x = b[o]; o += 1
        r |= (x & 0x7f) << s; s += 7
        if not x & 0x80: return r, o

def sleb(b, o):
    r = 0; s = 0
    while True:
        x = b[o]; o += 1
        r |= (x & 0x7f) << s; s += 7
        if not x & 0x80:
            if x & 0x40: r -= 1 << s
            return r, o

class Dex:
    def __init__(self, path):
        self.path = path
        self.b = bytearray(open(path, 'rb').read())
        b = self.b
        h = struct.unpack_from('<8sI20sIIIIIIIIIIIIIIIIIIIIIIIII', b, 0)[:]
        (self.magic, self.checksum, self.sig, self.file_size, self.header_size, self.endian,
         self.link_size, self.link_off, self.map_off, self.string_ids_size, self.string_ids_off,
         self.type_ids_size, self.type_ids_off, self.proto_ids_size, self.proto_ids_off,
         self.field_ids_size, self.field_ids_off, self.method_ids_size, self.method_ids_off,
         self.class_defs_size, self.class_defs_off, self.data_size, self.data_off) = h[:23]
        self._strs = {}
    def string(self, i):
        if i == 0xffffffff: return None
        if i in self._strs: return self._strs[i]
        off = struct.unpack_from('<I', self.b, self.string_ids_off + 4*i)[0]
        _, o = uleb(self.b, off)
        e = self.b.index(0, o)
        s = bytes(self.b[o:e]).decode('utf-8', 'replace')
        self._strs[i] = s
        return s
    def type(self, i):
        return self.string(struct.unpack_from('<I', self.b, self.type_ids_off + 4*i)[0])
    def proto(self, i):
        sh, ret, par = struct.unpack_from('<III', self.b, self.proto_ids_off + 12*i)
        ps = []
        if par:
            n = struct.unpack_from('<I', self.b, par)[0]
            ps = [self.type(struct.unpack_from('<H', self.b, par+4+2*k)[0]) for k in range(n)]
        return '(' + ''.join(ps) + ')' + self.type(ret)
    def method_id(self, i):
        c, p, n = struct.unpack_from('<HHI', self.b, self.method_ids_off + 8*i)
        return (self.type(c), self.string(n), self.proto(p))
    def field_id(self, i):
        c, t, n = struct.unpack_from('<HHI', self.b, self.field_ids_off + 8*i)
        return (self.type(c), self.string(n), self.type(t))
    def classes(self):
        for i in range(self.class_defs_size):
            ci, af, sup, ifs, src, ann, cd, sv = struct.unpack_from('<8I', self.b, self.class_defs_off + 32*i)
            yield dict(idx=i, name=self.type(ci), flags=af, super=self.type(sup) if sup != 0xffffffff else None, class_data=cd)
    def class_methods(self, cd):
        """returns list of (method_idx, access, code_off)"""
        if not cd: return []
        b = self.b
        sf, o = uleb(b, cd); inf, o = uleb(b, o); dm, o = uleb(b, o); vm, o = uleb(b, o)
        for _ in range(sf + inf):
            _, o = uleb(b, o); _, o = uleb(b, o)
        out = []
        for cnt in (dm, vm):
            idx = 0
            for _ in range(cnt):
                d, o = uleb(b, o); idx += d
                af, o = uleb(b, o); co, o = uleb(b, o)
                out.append((idx, af, co))
        return out
    def code(self, off):
        regs, ins, outs, tries, dbg, isz = struct.unpack_from('<HHHHII', self.b, off)
        return dict(regs=regs, ins=ins, outs=outs, tries=tries, insns_off=off+16, size=isz)
    def fix(self):
        b = self.b
        sha = hashlib.sha1(bytes(b[32:])).digest()
        b[12:32] = sha
        ck = zlib.adler32(bytes(b[12:])) & 0xffffffff
        struct.pack_into('<I', b, 8, ck)
    def save(self, path=None):
        self.fix()
        open(path or self.path, 'wb').write(self.b)

if __name__ == '__main__':
    d = Dex(sys.argv[1])
    pat = sys.argv[2] if len(sys.argv) > 2 else ''
    for c in d.classes():
        if pat in c['name']:
            print(c['name'], 'extends', c['super'])
