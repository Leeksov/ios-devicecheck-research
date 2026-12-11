// Trace every IOConnectCallMethod (+ IOServiceOpen / service names) in the target process.
const hex = (p, n) => (p.isNull() || n <= 0) ? '' : Array.from(new Uint8Array(p.readByteArray(Math.min(n, 0x4000)))).map(b => b.toString(16).padStart(2, '0')).join('');
const conns = {};
const svcName = Module.getGlobalExportByName('IORegistryEntryGetName');
Interceptor.attach(Module.getGlobalExportByName('IOServiceOpen'), {
  onEnter(a) { this.svc = a[0]; this.type = a[2].toInt32(); this.out = a[3]; },
  onLeave(r) { const name = Memory.alloc(128); new NativeFunction(svcName, 'int', ['uint', 'pointer'])(this.svc.toInt32(), name);
    const c = this.out.readU32(); conns[c] = name.readUtf8String(); send({ev: 'IOServiceOpen', svc: conns[c], type: this.type, conn: c, kr: r.toInt32()}); } });
Interceptor.attach(Module.getGlobalExportByName('IOConnectCallMethod'), {
  onEnter(a) {
    this.c = a[0].toInt32(); this.sel = a[1].toInt32();
    const nIn = a[3].toInt32(); const sc = []; for (let i = 0; i < nIn; i++) sc.push('0x' + a[2].add(i * 8).readU64().toString(16));
    this.scIn = sc; this.inS = hex(a[4], a[5].toInt32()); this.outSc = a[6]; this.outScCnt = a[7]; this.outS = a[8]; this.outSCnt = a[9];
    this.bt = Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0, 6).map(x => DebugSymbol.fromAddress(x).name || x.toString());
  },
  onLeave(r) {
    const n = this.outSCnt.isNull() ? 0 : Number(this.outSCnt.readU64());
    const outSc = []; if (!this.outScCnt.isNull()) { const k = this.outScCnt.readU32(); for (let i = 0; i < k; i++) outSc.push('0x' + this.outSc.add(i * 8).readU64().toString(16)); }
    send({ev: 'IOConnectCallMethod', conn: this.c, svc: conns[this.c] || '?', sel: this.sel, scalarIn: this.scIn, structIn: this.inS,
          kr: '0x' + (r.toInt32() >>> 0).toString(16), scalarOut: outSc, structOut: hex(this.outS, n), bt: this.bt });
  } });
const icm = Module.findGlobalExportByName('io_connect_method');
if (icm) Interceptor.attach(icm, { onEnter(a) { this.sel = a[1].toInt32(); this.bt = Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0, 8).map(x => DebugSymbol.fromAddress(x).name || x.toString()); },
  onLeave(r) { if (this.bt.some(n => n && n.startsWith('IOConnectCall'))) return; send({ev: 'io_connect_method', sel: this.sel, kr: r.toInt32(), bt: this.bt}); } });
send({ev: 'iokit.ready', proc: Process.id});
