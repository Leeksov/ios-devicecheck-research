import ObjC from "frida-objc-bridge";
const m = ObjC.classes.DCCryptoUtilities['+ identityCertificateOptions'];
Interceptor.attach(m.implementation, { onLeave(r) {
  const d = new ObjC.Object(r); d.setObject_forKey_((globalThis.ISSUE_LABEL || 'dc-research-label'), 'KeychainLabel');
  send({ev: 'opts.patched', opts: d.toString()}); } });
const enc = ObjC.classes.DCCertificateGenerator['- _encryptData:serverSyncedDate:error:'] || ObjC.classes.DCCertificateGenerator['- encryptData:serverSyncedDate:error:'];
Interceptor.attach(enc.implementation, { onEnter(a) { const d = new ObjC.Object(a[2]);
  send({ev: 'chain', synced: a[3].isNull() ? null : new ObjC.Object(a[3]).toString(), pem: d.bytes().readUtf8String(d.length())}); } });
send({ev: 'issue.ready'});
Process.setExceptionHandler(d => {
  send({ev: 'CRASH', type: d.type, addr: d.address.toString(), mem: d.memory ? JSON.stringify(d.memory) : null,
        pc: DebugSymbol.fromAddress(d.context.pc).toString(),
        bt: Thread.backtrace(d.context, Backtracer.ACCURATE).slice(0, 25).map(a => DebugSymbol.fromAddress(a).toString())});
  return false; });
