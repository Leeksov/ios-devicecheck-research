import json, sys, base64, zlib
from cryptography import x509
r = [json.loads(l) for l in open(sys.argv[1]) if l.startswith('{"sig"')][-1]
j = json.loads(zlib.decompress(base64.b64decode(r['att']), -15))
leaf = x509.load_der_x509_certificate(base64.b64decode(j['certs'][0]))
ext = leaf.extensions.get_extension_for_oid(x509.ObjectIdentifier('1.2.840.113635.100.10.1')).value.value
def tlv(b, i):
    t = b[i]; i += 1; tagnum = t & 0x1f
    if tagnum == 0x1f:
        tagnum = 0
        while True:
            c = b[i]; i += 1; tagnum = (tagnum << 7) | (c & 0x7f)
            if not c & 0x80: break
    l = b[i]; i += 1
    if l & 0x80:
        n = l & 0x7f; l = int.from_bytes(b[i:i+n], 'big'); i += n
    return t, tagnum, b[i:i+l], i + l
t, n, body, _ = tlv(ext, 0); assert t == 0x04          # OCTET STRING wrapper
t, n, s, _ = tlv(body, 0); print('outer tag', hex(t), 'len', len(s))  # SET
i = 0
while i < len(s):
    t, tag, v, i = tlv(s, i)
    _, _, seq, _ = tlv(v, 0)                            # SEQUENCE
    _, _, name, k = tlv(seq, 0)
    vt, _, val, _ = tlv(seq, k)
    if vt == 0x02: shown = int.from_bytes(val, 'big'); shown = f'{shown} (0x{shown:x})'
    else:
        try: shown = val.decode()
        except: shown = val.hex()
    print(f'  [priv tag {tag:>11} = {bytes.fromhex(f"{tag:08x}")!r}] {name.decode():5} {"INT" if vt==2 else "OCT"} {shown}')
print('leaf CN = SHA256-like hex:', leaf.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value)
print('leaf pubkey alg', leaf.public_key().curve.name, 'sig', leaf.signature_hash_algorithm.name)
