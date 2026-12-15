#!/usr/bin/env python3
"""Patch 2nr (pl.rs.sip.softphone.newapp) 2.1.18 xapk.

Fix: ApiCallUseCase.access$getErrorBody catch-block shows Throwable.getMessage() raw
('java.lang.IllegalStateException: Expected BEGIN_OBJECT but was STRING ...') when the
server's error body is not JSON (e.g. Cloudflare HTML block page). Patch: nop the
`if-nez v8, :use_message` so the app's own fallback string ("Unknown error") is used.
Then re-sign every split with the same key (v1+v2) and re-pack the xapk.

NOTE: cosmetic fix only. It does not change what the server answers.

usage: python3 tools/patch_2nr.py in.xapk out.xapk [--key k.pem --cert c.pem]
"""
import argparse, os, re, struct, sys, tempfile, zipfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import apksign
from dexlib import Dex

# move-exception v8; invoke-virtual {v8} Throwable.getMessage; move-result-object v8; if-nez v8,+13
PAT = re.compile(rb'\x0d\x08\x6e\x10(..)\x08\x00\x0c\x08\x39\x08\x0d\x00', re.S)
CLS = 'Lpl/rs/sip/softphone/newapp/logic/api/ApiCallUseCase;'


def patch_dex(blob):
    hits = list(PAT.finditer(blob))
    if not hits:
        return blob, 'none'
    if len(hits) != 1:
        raise SystemExit('ambiguous pattern: %d hits' % len(hits))
    m = hits[0]
    with tempfile.NamedTemporaryFile(suffix='.dex') as t:
        t.write(blob)
        t.flush()
        dx = Dex(t.name)
        c, n, _ = dx.method_id(struct.unpack('<H', m.group(1))[0])
        assert (c, n) == ('Ljava/lang/Throwable;', 'getMessage'), (c, n)
        inside = False
        for cl in dx.classes():
            if cl['name'] != CLS:
                continue
            for mi, af, co in dx.class_methods(cl['class_data']):
                if co:
                    ci = dx.code(co)
                    if ci['insns_off'] <= m.start() < ci['insns_off'] + ci['size'] * 2:
                        inside = True
        assert inside, 'match not inside ApiCallUseCase'
        dx.b[m.end() - 4:m.end()] = b'\0\0\0\0'
        dx.fix()
        return bytes(dx.b), 'patched'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('inp')
    ap.add_argument('out')
    ap.add_argument('--key', default='signing-key.pem')
    ap.add_argument('--cert', default='signing-cert.pem')
    a = ap.parse_args()
    key, cert = apksign.load_or_create_key(a.key, a.cert)
    zin = zipfile.ZipFile(a.inp)
    zout = zipfile.ZipFile(a.out, 'w', zipfile.ZIP_STORED)
    total = {'patched': 0}
    for zi in zin.infolist():
        data = zin.read(zi.filename)
        if zi.filename.endswith('.apk'):
            def edit(entries):
                for e in entries:
                    if re.fullmatch(r'classes\d*\.dex', e['name']):
                        nb, st = patch_dex(apksign.content(e))
                        if st == 'patched':
                            apksign.set_content(e, nb)
                            total['patched'] += 1
            data = apksign.sign_apk(data, key, cert, edit)
        zout.writestr(zi.filename, data)
    zout.close()
    if total['patched'] != 1:
        raise SystemExit('expected exactly 1 patched dex, got %d' % total['patched'])
    print('ok ->', a.out)


if __name__ == '__main__':
    main()
