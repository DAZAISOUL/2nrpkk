import struct, sys
sys.path.insert(0, __import__('os').path.dirname(__file__))
from dexlib import *

OPS = {}
def reg(start, names, fmt):
    for i, n in enumerate(names.split()):
        OPS[start+i] = (n, fmt)
reg(0x00,'nop','10x'); reg(0x01,'move','12x'); reg(0x02,'move/from16','22x'); reg(0x03,'move/16','32x')
reg(0x04,'move-wide','12x'); reg(0x05,'move-wide/from16','22x'); reg(0x06,'move-wide/16','32x')
reg(0x07,'move-object','12x'); reg(0x08,'move-object/from16','22x'); reg(0x09,'move-object/16','32x')
reg(0x0a,'move-result move-result-wide move-result-object move-exception return-void','11x')
OPS[0x0e]=('return-void','10x')
reg(0x0f,'return return-wide return-object','11x')
OPS[0x12]=('const/4','11n'); OPS[0x13]=('const/16','21s'); OPS[0x14]=('const','31i'); OPS[0x15]=('const/high16','21h')
OPS[0x16]=('const-wide/16','21s'); OPS[0x17]=('const-wide/32','31i'); OPS[0x18]=('const-wide','51l'); OPS[0x19]=('const-wide/high16','21h')
OPS[0x1a]=('const-string','21c'); OPS[0x1b]=('const-string/jumbo','31c'); OPS[0x1c]=('const-class','21c')
OPS[0x1d]=('monitor-enter','11x'); OPS[0x1e]=('monitor-exit','11x'); OPS[0x1f]=('check-cast','21c')
OPS[0x20]=('instance-of','22c'); OPS[0x21]=('array-length','12x'); OPS[0x22]=('new-instance','21c'); OPS[0x23]=('new-array','22c')
OPS[0x24]=('filled-new-array','35c'); OPS[0x25]=('filled-new-array/range','3rc'); OPS[0x26]=('fill-array-data','31t')
OPS[0x27]=('throw','11x'); OPS[0x28]=('goto','10t'); OPS[0x29]=('goto/16','20t'); OPS[0x2a]=('goto/32','30t')
OPS[0x2b]=('packed-switch','31t'); OPS[0x2c]=('sparse-switch','31t')
reg(0x2d,'cmpl-float cmpg-float cmpl-double cmpg-double cmp-long','23x')
reg(0x32,'if-eq if-ne if-lt if-ge if-gt if-le','22t')
reg(0x38,'if-eqz if-nez if-ltz if-gez if-gtz if-lez','21t')
reg(0x44,'aget aget-wide aget-object aget-boolean aget-byte aget-char aget-short aput aput-wide aput-object aput-boolean aput-byte aput-char aput-short','23x')
reg(0x52,'iget iget-wide iget-object iget-boolean iget-byte iget-char iget-short iput iput-wide iput-object iput-boolean iput-byte iput-char iput-short','22c')
reg(0x60,'sget sget-wide sget-object sget-boolean sget-byte sget-char sget-short sput sput-wide sput-object sput-boolean sput-byte sput-char sput-short','21c')
reg(0x6e,'invoke-virtual invoke-super invoke-direct invoke-static invoke-interface','35c')
reg(0x74,'invoke-virtual/range invoke-super/range invoke-direct/range invoke-static/range invoke-interface/range','3rc')
reg(0x7b,'neg-int not-int neg-long not-long neg-float neg-double int-to-long int-to-float int-to-double long-to-int long-to-float long-to-double float-to-int float-to-long float-to-double double-to-int double-to-long double-to-float int-to-byte int-to-char int-to-short','12x')
reg(0x90,'add-int sub-int mul-int div-int rem-int and-int or-int xor-int shl-int shr-int ushr-int add-long sub-long mul-long div-long rem-long and-long or-long xor-long shl-long shr-long ushr-long add-float sub-float mul-float div-float rem-float add-double sub-double mul-double div-double rem-double','23x')
reg(0xb0,'add-int/2addr sub-int/2addr mul-int/2addr div-int/2addr rem-int/2addr and-int/2addr or-int/2addr xor-int/2addr shl-int/2addr shr-int/2addr ushr-int/2addr add-long/2addr sub-long/2addr mul-long/2addr div-long/2addr rem-long/2addr and-long/2addr or-long/2addr xor-long/2addr shl-long/2addr shr-long/2addr ushr-long/2addr add-float/2addr sub-float/2addr mul-float/2addr div-float/2addr rem-float/2addr add-double/2addr sub-double/2addr mul-double/2addr div-double/2addr rem-double/2addr','12x')
reg(0xd0,'add-int/lit16 rsub-int mul-int/lit16 div-int/lit16 rem-int/lit16 and-int/lit16 or-int/lit16 xor-int/lit16','22s')
reg(0xd8,'add-int/lit8 rsub-int/lit8 mul-int/lit8 div-int/lit8 rem-int/lit8 and-int/lit8 or-int/lit8 xor-int/lit8 shl-int/lit8 shr-int/lit8 ushr-int/lit8','22b')
OPS[0xfa]=('invoke-polymorphic','45cc'); OPS[0xfb]=('invoke-polymorphic/range','4rcc')
OPS[0xfc]=('invoke-custom','35c'); OPS[0xfd]=('invoke-custom/range','3rc'); OPS[0xfe]=('const-method-handle','21c'); OPS[0xff]=('const-method-type','21c')

FMT_UNITS = {'10x':1,'12x':1,'11n':1,'11x':1,'10t':1,'20t':2,'22x':2,'21t':2,'21s':2,'21h':2,'21c':2,'23x':2,'22b':2,'22t':2,'22s':2,'22c':2,'30t':3,'32x':3,'31i':3,'31t':3,'31c':3,'35c':3,'3rc':3,'45cc':4,'4rcc':4,'51l':5}
IDXKIND = {}  # opcode -> kind of index
def kind(op, n):
    if n.startswith('const-string'): return 'str'
    if n in ('const-class','check-cast','instance-of','new-instance','new-array','filled-new-array','filled-new-array/range'): return 'type'
    if n.startswith('iget') or n.startswith('iput') or n.startswith('sget') or n.startswith('sput'): return 'field'
    if n.startswith('invoke'): return 'meth'
    return None

def ref(d, k, i):
    if k == 'str': return '"%s"' % d.string(i).encode('unicode_escape').decode()
    if k == 'type': return d.type(i)
    if k == 'field':
        c, n, t = d.field_id(i); return '%s->%s:%s' % (c, n, t)
    if k == 'meth':
        c, n, p = d.method_id(i); return '%s->%s%s' % (c, n, p)
    return '#%d' % i

def disasm(d, code_off):
    ci = d.code(code_off)
    b = d.b
    o = ci['insns_off']; end = o + ci['size']*2
    out = []
    base = o
    while o < end:
        u = struct.unpack_from('<H', b, o)[0]
        pc = (o-base)//2
        if u in (0x0100, 0x0200, 0x0300) :
            if u == 0x0100:
                sz = struct.unpack_from('<H', b, o+2)[0]; n = 4 + sz*2
                out.append((pc, 'packed-switch-payload size=%d' % sz, n)); o += n*2; continue
            if u == 0x0200:
                sz = struct.unpack_from('<H', b, o+2)[0]; n = 2 + sz*4
                out.append((pc, 'sparse-switch-payload size=%d' % sz, n)); o += n*2; continue
            if u == 0x0300:
                w, sz = struct.unpack_from('<HI', b, o+2); n = 4 + (w*sz+1)//2
                out.append((pc, 'fill-array-data-payload', n)); o += n*2; continue
        op = u & 0xff
        name, fmt = OPS.get(op, ('unk%02x' % op, '10x'))
        units = FMT_UNITS[fmt]
        w = struct.unpack_from('<%dH' % units, b, o)
        A = (u >> 8) & 0xf; B = (u >> 12) & 0xf; AA = u >> 8
        k = kind(op, name)
        s = name + ' '
        if fmt == '10x': s = name
        elif fmt == '12x': s += 'v%d, v%d' % (A, B)
        elif fmt == '11n':
            v = B - 16 if B > 7 else B; s += 'v%d, #%d' % (A, v)
        elif fmt == '11x': s += 'v%d' % AA
        elif fmt == '10t':
            t = AA - 256 if AA > 127 else AA; s += '%+d (->%d)' % (t, pc+t)
        elif fmt == '20t':
            t = struct.unpack_from('<h', b, o+2)[0]; s += '%+d (->%d)' % (t, pc+t)
        elif fmt == '22x': s += 'v%d, v%d' % (AA, w[1])
        elif fmt == '21t':
            t = struct.unpack_from('<h', b, o+2)[0]; s += 'v%d, %+d (->%d)' % (AA, t, pc+t)
        elif fmt == '21s':
            t = struct.unpack_from('<h', b, o+2)[0]; s += 'v%d, #%d' % (AA, t)
        elif fmt == '21h': s += 'v%d, #0x%x0000' % (AA, w[1])
        elif fmt == '21c': s += 'v%d, %s' % (AA, ref(d, k, w[1]))
        elif fmt == '23x': s += 'v%d, v%d, v%d' % (AA, w[1] & 0xff, w[1] >> 8)
        elif fmt == '22b':
            c = struct.unpack_from('<b', b, o+3)[0]; s += 'v%d, v%d, #%d' % (AA, w[1] & 0xff, c)
        elif fmt == '22t':
            t = struct.unpack_from('<h', b, o+2)[0]; s += 'v%d, v%d, %+d (->%d)' % (A, B, t, pc+t)
        elif fmt == '22s':
            c = struct.unpack_from('<h', b, o+2)[0]; s += 'v%d, v%d, #%d' % (A, B, c)
        elif fmt == '22c': s += 'v%d, v%d, %s' % (A, B, ref(d, k, w[1]))
        elif fmt == '30t':
            t = struct.unpack_from('<i', b, o+2)[0]; s += '%+d (->%d)' % (t, pc+t)
        elif fmt == '32x': s += 'v%d, v%d' % (w[1], w[2])
        elif fmt == '31i':
            t = struct.unpack_from('<i', b, o+2)[0]; s += 'v%d, #%d' % (AA, t)
        elif fmt == '31t':
            t = struct.unpack_from('<i', b, o+2)[0]; s += 'v%d, %+d (->%d)' % (AA, t, pc+t)
        elif fmt == '31c':
            idx = struct.unpack_from('<I', b, o+2)[0]; s += 'v%d, %s' % (AA, ref(d, k, idx))
        elif fmt == '35c':
            cnt = B; regs = [w[2] & 0xf, (w[2]>>4)&0xf, (w[2]>>8)&0xf, (w[2]>>12)&0xf, A][:cnt]
            s += '{%s}, %s' % (', '.join('v%d' % r for r in regs), ref(d, k, w[1]))
        elif fmt == '3rc':
            s += '{v%d..v%d}, %s' % (w[2], w[2]+AA-1, ref(d, k, w[1]))
        elif fmt == '51l':
            v = struct.unpack_from('<q', b, o+2)[0]; s += 'v%d, #%d' % (AA, v)
        else: s += '?'
        out.append((pc, s, units))
        o += units*2
    return ci, out

def find_methods(d, cls, mname=None):
    for c in d.classes():
        if c['name'] == cls:
            for (mi, af, co) in d.class_methods(c['class_data']):
                m = d.method_id(mi)
                if mname is None or m[1] == mname:
                    yield mi, af, co, m

if __name__ == '__main__':
    d = Dex(sys.argv[1]); cls = sys.argv[2]; mn = sys.argv[3] if len(sys.argv) > 3 else None
    for mi, af, co, m in find_methods(d, cls, mn):
        print('# method', m[0], m[1], m[2], 'access=0x%x' % af, 'code=0x%x' % co if co else 'abstract/native')
        if mn is not None and co:
            ci, ins = disasm(d, co)
            print('  regs=%d ins=%d outs=%d tries=%d' % (ci['regs'], ci['ins'], ci['outs'], ci['tries']))
            for pc, s, n in ins: print('  %04x: %s' % (pc, s))
