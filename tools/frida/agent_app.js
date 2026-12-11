import ObjC from "frida-objc-bridge";
const b64 = o => o && !o.isNull?.() ? o.base64EncodedStringWithOptions_(0).toString() : null;
rpc.exports = {
  token() {
    ObjC.schedule(ObjC.mainQueue, () => {
      const dev = ObjC.classes.DCDevice.currentDevice();
      send({supported: dev.isSupported()});
      dev.generateTokenWithCompletionHandler_(new ObjC.Block({retType:'void', argTypes:['object','object'],
        implementation(tok, err){ send({token: tok ? b64(tok) : null, err: err ? err.toString() : null}); }}));
    });
  },
  baa(text) {
    const conn = ObjC.classes.NSXPCConnection.alloc().initWithMachServiceName_options_("com.apple.devicecheckd", 0);
    conn.setRemoteObjectInterface_(ObjC.classes.DCDeviceMetadataInterface.XPCInterface());
    conn.resume();
    const proxy = conn.remoteObjectProxyWithErrorHandler_(new ObjC.Block({retType:'void', argTypes:['object'],
        implementation(e){ send({xpcErr: e.toString()}); }}));
    const data = ObjC.classes.NSString.stringWithString_(text).dataUsingEncoding_(4);
    proxy.baaSignatureForData_completion_(data, new ObjC.Block({retType:'void', argTypes:['object','object','object'],
      implementation(sig, att, err){ send({sig: sig ? b64(sig) : null, att: att ? b64(att) : null, err: err ? err.toString() : null}); }}));
  }
};
