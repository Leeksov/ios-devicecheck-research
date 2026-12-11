import json, sys, base64, zlib, re
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
r = [json.loads(l) for l in open(sys.argv[1]) if l.startswith('{"sig"')][-1]
sig = base64.b64decode(r['sig']); att = base64.b64decode(r['att'])
raw = zlib.decompress(att, -15)
j = json.loads(raw); print('attestation JSON keys:', list(j.keys()))
certs = [x509.load_der_x509_certificate(base64.b64decode(c)) for c in list(j.values())[0]]
leaf = certs[0]; print('leaf CN', leaf.subject.rfc4514_string()[:100], 'valid', leaf.not_valid_before_utc, '->', leaf.not_valid_after_utc)
for h in (hashes.SHA256(),):
    try: leaf.public_key().verify(sig, b'hello-from-sandbox', ec.ECDSA(h)); print('SIGNATURE VALID (ECDSA-SHA256 over raw data) with leaf key')
    except Exception as e: print('verify failed', e)
ext = leaf.extensions.get_extension_for_oid(x509.ObjectIdentifier('1.2.840.113635.100.10.1')).value.value
# crude dump of tagged fields: printable 4-char tags followed by values
for m in re.finditer(rb'\x16\x04([A-Za-z]{4})\x04.([\x20-\x7e]+)', ext): print('  ', m.group(1).decode(), '=', m.group(2).decode())
for m in re.finditer(rb'\x16\x04([A-Za-z]{4})\x02\x01?.', ext): pass
print('  raw ext hex', ext.hex()[:120], '...')
