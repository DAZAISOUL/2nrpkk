"""Minimal pure-python APK re-signer: zip rewrite + zipalign + v1 (JAR) + v2 signature.
Needs only `cryptography`. Written because apksigner/zipalign are not always at hand.
"""
import base64, datetime, hashlib, io, struct, zlib, zipfile
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

V2_ID = 0x7109871a
PAD_ID = 0x42726577
MAGIC = b'APK Sig Block 42'


# ---------------------------------------------------------------- keys
def load_or_create_key(key_path, cert_path):
    import os
    if os.path.exists(key_path) and os.path.exists(cert_path):
        key = serialization.load_pem_private_key(open(key_path, 'rb').read(), None)
        cert = x509.load_pem_x509_certificate(open(cert_path, 'rb').read())
        return key, cert
    key = rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, '2nr patched build')])
    now = datetime.datetime(2024, 1, 1)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365 * 40))
            .sign(key, hashes.SHA256()))
    open(key_path, 'wb').write(key.private_bytes(serialization.Encoding.PEM,
                               serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    open(cert_path, 'wb').write(cert.public_bytes(serialization.Encoding.PEM))
    return key, cert


# ---------------------------------------------------------------- zip io
def read_entries(data):
    zf = zipfile.ZipFile(io.BytesIO(data))
    out = []
    for zi in zf.infolist():
        nl, el = struct.unpack_from('<HH', data, zi.header_offset + 26)
        start = zi.header_offset + 30 + nl + el
        out.append(dict(name=zi.filename, method=zi.compress_type, crc=zi.CRC,
                        usize=zi.file_size, raw=bytes(data[start:start + zi.compress_size]),
                        dt=zi.date_time))
    return out


def content(e):
    return e['raw'] if e['method'] == 0 else zlib.decompress(e['raw'], -15)


def set_content(e, blob, deflate=True):
    e['crc'] = zlib.crc32(blob) & 0xffffffff
    e['usize'] = len(blob)
    if deflate:
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        e['raw'] = c.compress(blob) + c.flush()
        e['method'] = 8
    else:
        e['raw'] = blob
        e['method'] = 0


def new_entry(name, blob, deflate=True):
    e = dict(name=name, dt=(1981, 1, 1, 1, 1, 0), method=0, crc=0, usize=0, raw=b'')
    set_content(e, blob, deflate)
    return e


def _dos(dt):
    y, mo, d, h, mi, s = dt
    return ((h << 11) | (mi << 5) | (s // 2)) & 0xffff, (((max(y, 1980) - 1980) << 9) | (mo << 5) | d) & 0xffff


def write_zip(entries):
    """returns (entries_part, central_directory, eocd). stored entries are zipaligned (4, .so -> 4096)."""
    buf = bytearray()
    cd = bytearray()
    for e in entries:
        nb = e['name'].encode('utf-8')
        flags = 0x800 if any(c > 127 for c in nb) else 0
        t, d = _dos(e['dt'])
        pad = 0
        if e['method'] == 0:
            align = 4096 if e['name'].endswith('.so') else 4
            pad = (-(len(buf) + 30 + len(nb))) % align
        off = len(buf)
        buf += struct.pack('<IHHHHHIIIHH', 0x04034b50, 20, flags, e['method'], t, d, e['crc'],
                           len(e['raw']), e['usize'], len(nb), pad)
        buf += nb + b'\0' * pad + e['raw']
        cd += struct.pack('<IHHHHHHIIIHHHHHII', 0x02014b50, 20, 20, flags, e['method'], t, d, e['crc'],
                          len(e['raw']), e['usize'], len(nb), 0, 0, 0, 0, 0, off)
        cd += nb
    eocd = struct.pack('<IHHHHIIH', 0x06054b50, 0, 0, len(entries), len(entries), len(cd), len(buf), 0)
    return bytes(buf), bytes(cd), eocd


# ---------------------------------------------------------------- v1 (JAR) signature
def _wrap(line):
    b = line.encode('utf-8')
    out = [b[:72]]
    b = b[72:]
    while b:
        out.append(b' ' + b[:71])
        b = b[71:]
    return b'\r\n'.join(out) + b'\r\n'


def _is_sigfile(n):
    if n == 'META-INF/MANIFEST.MF':
        return True
    return n.startswith('META-INF/') and n.count('/') == 1 and n.rsplit('.', 1)[-1] in ('SF', 'RSA', 'DSA', 'EC')


def v1_files(entries, key, cert):
    sections = []
    for e in entries:
        if e['name'].endswith('/') or _is_sigfile(e['name']):
            continue
        dig = base64.b64encode(hashlib.sha256(content(e)).digest()).decode()
        sections.append((e['name'], _wrap('Name: ' + e['name']) + _wrap('SHA-256-Digest: ' + dig) + b'\r\n'))
    manifest = b'Manifest-Version: 1.0\r\nCreated-By: 1.0 (Android)\r\n\r\n' + b''.join(s for _, s in sections)
    sf = (b'Signature-Version: 1.0\r\nCreated-By: 1.0 (Android)\r\n' +
          _wrap('SHA-256-Digest-Manifest: ' + base64.b64encode(hashlib.sha256(manifest).digest()).decode()) +
          b'X-Android-APK-Signed: 2\r\n\r\n')
    for n, s in sections:
        sf += _wrap('Name: ' + n) + _wrap('SHA-256-Digest: ' + base64.b64encode(hashlib.sha256(s).digest()).decode()) + b'\r\n'
    rsa_blob = (pkcs7.PKCS7SignatureBuilder().set_data(sf).add_signer(cert, key, hashes.SHA256())
                .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature,
                                                   pkcs7.PKCS7Options.Binary,
                                                   pkcs7.PKCS7Options.NoCapabilities]))
    return manifest, sf, rsa_blob


# ---------------------------------------------------------------- v2 signature
def _lp(b):
    return struct.pack('<I', len(b)) + b


def v2_digest(entries_part, cd, eocd):
    chunks = []
    for sec in (entries_part, cd, eocd):
        for i in range(0, len(sec), 1 << 20):
            c = sec[i:i + (1 << 20)]
            chunks.append(hashlib.sha256(b'\xa5' + struct.pack('<I', len(c)) + c).digest())
        # (a zero-length section would produce no chunks, never the case for these three)
    return hashlib.sha256(b'\x5a' + struct.pack('<I', len(chunks)) + b''.join(chunks)).digest()


def v2_block(entries_part, cd, eocd, key, cert):
    alg = 0x0103  # RSASSA-PKCS1-v1_5 + SHA2-256
    digest = v2_digest(entries_part, cd, eocd)
    signed = (_lp(_lp(struct.pack('<I', alg) + _lp(digest))) +
              _lp(_lp(cert.public_bytes(serialization.Encoding.DER))) +
              _lp(b''))
    sig = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
    pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    signer = _lp(signed) + _lp(_lp(struct.pack('<I', alg) + _lp(sig))) + _lp(pub)
    value = _lp(_lp(signer))
    pairs = struct.pack('<QI', len(value) + 4, V2_ID) + value
    total = 8 + len(pairs) + 8 + 16
    pad = (-total) % 4096
    if pad:
        if pad < 12:
            pad += 4096
        pairs += struct.pack('<QI', pad - 8 + 4, PAD_ID) + b'\0' * (pad - 12)
    size = len(pairs) + 8 + 16
    return struct.pack('<Q', size) + pairs + struct.pack('<Q', size) + MAGIC


# ---------------------------------------------------------------- public api
def sign_apk(data, key, cert, edit=None):
    """re-zip + zipalign + v1 + v2.  edit(entries) may modify entries before signing."""
    entries = [e for e in read_entries(data) if not _is_sigfile(e['name'])]
    if edit:
        edit(entries)
    manifest, sf, rsa_blob = v1_files(entries, key, cert)
    entries += [new_entry('META-INF/MANIFEST.MF', manifest), new_entry('META-INF/CERT.SF', sf),
                new_entry('META-INF/CERT.RSA', rsa_blob)]
    part, cd, eocd = write_zip(entries)
    blk = v2_block(part, cd, eocd, key, cert)
    eocd2 = eocd[:16] + struct.pack('<I', len(part) + len(blk)) + eocd[20:]
    return part + blk + cd + eocd2


def verify_v2(data, cert_der=None):
    """independent re-derivation of the v2 check. returns list of problems (empty = ok)."""
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    p = []
    eo = data.rfind(b'PK\x05\x06')
    cd_size, cd_off = struct.unpack_from('<II', data, eo + 12)
    if data[cd_off - 16:cd_off] != MAGIC:
        return ['no signing block']
    size2 = struct.unpack_from('<Q', data, cd_off - 24)[0]
    blk_start = cd_off - size2 - 8
    if struct.unpack_from('<Q', data, blk_start)[0] != size2:
        p.append('block size mismatch')
    pos, end = blk_start + 8, cd_off - 24
    val = None
    while pos < end:
        ln, idc = struct.unpack_from('<QI', data, pos)
        if idc == V2_ID:
            val = data[pos + 12:pos + 8 + ln]
        pos += 8 + ln
    if val is None:
        return p + ['no v2 pair']
    rd = lambda b, o: (b[o + 4:o + 4 + struct.unpack_from('<I', b, o)[0]], o + 4 + struct.unpack_from('<I', b, o)[0])
    signers, _ = rd(val, 0)
    signer, _ = rd(signers, 0)
    signed, o = rd(signer, 0)
    sigs, o = rd(signer, o)
    pub, o = rd(signer, o)
    rec, _ = rd(sigs, 0)
    alg = struct.unpack_from('<I', rec, 0)[0]
    sig, _ = rd(rec, 4)
    load_der_public_key(pub).verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
    digs, o2 = rd(signed, 0)
    drec, _ = rd(digs, 0)
    want, _ = rd(drec, 4)
    eocd = data[eo:eo + 22]
    eocd = eocd[:16] + struct.pack('<I', blk_start) + eocd[20:]
    got = v2_digest(data[:blk_start], data[cd_off:cd_off + cd_size], eocd)
    if got != want:
        p.append('digest mismatch')
    if alg != 0x0103:
        p.append('alg %x' % alg)
    return p
