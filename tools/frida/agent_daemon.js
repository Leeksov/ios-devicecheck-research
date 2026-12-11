import ObjC from "frida-objc-bridge";
// Hooks devicecheckd token generation: encryptData input, HKDF output, GCM plaintext, final blob.
const hex = (p, n) => Array.from(new Uint8Array(p.readByteArray(n))).map(b => b.toString(16).padStart(2,'0')).join('');
const ObjC_ = ObjC;
const gen = ObjC_.classes.DCCertificateGenerator;

const encM = gen['- encryptData:serverSyncedDate:error:'] || gen['- _encryptData:serverSyncedDate:error:'];
send({ev:'hooking', sel: encM.selector ? encM.selector.toString() : '?'});
Interceptor.attach(encM.implementation, {
  onEnter(a) {
    const self = new ObjC_.Object(a[0]);
    const data = new ObjC_.Object(a[2]);
    send({ev: 'encryptData.enter',
          appID: self.$ivars._context.clientAppID().toString(),
          serverPub: hex(self.$ivars._publicKey.bytes(), self.$ivars._publicKey.length()),
          syncedDate: a[3].isNull() ? null : new ObjC_.Object(a[3]).toString(),
          data: data.bytes().readUtf8String(data.length())});
  },
  onLeave(r) {
    if (r.isNull()) { send({ev: 'encryptData.leave', blob: null}); return; }
    const d = new ObjC_.Object(r);
    send({ev: 'encryptData.leave', len: d.length(), blob: hex(d.bytes(), d.length())});
  }
});

function hookExp(name, cb) {
  const p = Module.findGlobalExportByName(name);
  if (p) Interceptor.attach(p, cb); else send({ev: 'missing', name});
}
// cchkdf(di, ikm_len, ikm, salt_len, salt, info_len, info, out_len, out)
hookExp('cchkdf', {
  onEnter(a) { this.out = a[8]; this.n = a[7].toInt32();
    send({ev: 'hkdf', ikm: hex(a[2], a[1].toInt32()), saltLen: a[3].toInt32(), infoLen: a[5].toInt32()}); },
  onLeave() { send({ev: 'hkdf.out', okm: hex(this.out, this.n)}); }
});
// ccgcm_one_shot(mode, key_len, key, iv_len, iv, adata_len, adata, nbytes, in, out, tag_len, tag)
hookExp('ccgcm_one_shot', {
  onEnter(a) { send({ev: 'gcm', key: hex(a[2], a[1].toInt32()), iv: hex(a[4], a[3].toInt32()),
                     aadLen: a[5].toInt32(), plain: hex(a[8], a[7].toInt32())}); }
});
send({ev: 'ready'});
