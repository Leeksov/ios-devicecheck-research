import ObjC from "frida-objc-bridge";
const df = ObjC.classes.NSDateFormatter['- dateFromServerString:withError:'];
if (df) Interceptor.attach(df.implementation, { onEnter(a) { send({ev: 'date.header', value: new ObjC.Object(a[2]).toString()}); } });
const hooked = new Set();
const sess = ObjC.classes.NSURLSession['- dataTaskWithRequest:completionHandler:'];
Interceptor.attach(sess.implementation, { onEnter(a) {
  const r = new ObjC.Object(a[2]); const url = r.URL().absoluteString().toString();
  if (!url.includes('humb')) return;
  send({ev: 'http.request', url, method: r.HTTPMethod().toString(), headers: r.allHTTPHeaderFields().toString(), bodyLen: r.HTTPBody().length()});
  const inv = a[3].add(16).readPointer().strip();
  if (hooked.has(inv.toString())) return; hooked.add(inv.toString());
  Interceptor.attach(inv, { onEnter(b) {
    const out = {ev: 'http.response'};
    if (!b[2].isNull()) { const resp = new ObjC.Object(b[2]); out.status = resp.statusCode(); out.headers = resp.allHeaderFields().toString(); }
    if (!b[1].isNull()) { const d = new ObjC.Object(b[1]); out.body = d.bytes().readUtf8String(d.length()); }
    if (!b[3].isNull()) out.err = new ObjC.Object(b[3]).toString();
    send(out); } });
} });
send({ev: 'mad.ready'});
