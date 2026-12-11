import json, sys, struct, hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography import x509
recs = [json.loads(l) for l in open(sys.argv[1])]
blob = bytes.fromhex([r for r in recs if r.get('ev')=='encryptData.leave'][-1]['blob'])
ikm = bytes.fromhex([r for r in recs if r.get('ev')=='hkdf'][-1]['ikm'])
okm = HKDF(hashes.SHA256(), 44, salt=None, info=None).derive(ikm)
assert okm.hex() == [r for r in recs if r.get('ev')=='hkdf.out'][-1]['okm'], 'HKDF mismatch'
ver, = struct.unpack_from('<I', blob, 0); tag = blob[4:20]; spub = blob[20:85]; epub = blob[85:150]
plen, = struct.unpack_from('<I', blob, 150); ct = blob[154:]
print('total', len(blob), 'ver', ver, 'plen', plen, 'ct', len(ct), 'check 235+..', len(blob) == 154 + plen)
print('serverPub', spub.hex()[:20], '... ephPub', epub.hex()[:20])
pt = AESGCM(okm[:32]).decrypt(okm[32:], ct + tag, None)
assert pt[:65] == epub
ts, = struct.unpack_from('<d', pt, 65); dl, al = struct.unpack_from('<II', pt, 73)
data = pt[81:81+dl]; app = pt[81+dl:81+dl+al]
print('timestamp', ts, 'dataLen', dl, 'appID', app, 'exact', 81+dl+al == len(pt))
for pem in data.split(b'-----END CERTIFICATE-----')[:-1]:
    c = x509.load_pem_x509_certificate(pem + b'-----END CERTIFICATE-----')
    print('CERT subj=', c.subject.rfc4514_string()[:90], '| issuer=', c.issuer.rfc4514_string()[:60])
    print('     valid', c.not_valid_before, '->', c.not_valid_after, 'serial', hex(c.serial_number))
    for e in c.extensions: print('     ext', e.oid.dotted_string, len(e.value.value) if hasattr(e.value,'value') else e.value)
