# usage: trigger.py <bundleId> token|baa [seconds]
import frida, sys, json, time, os
D = os.path.dirname(os.path.abspath(__file__))
dev = frida.get_device_manager().add_remote_device(__import__('os').environ.get('DEV','127.0.0.1'))
bid, mode = sys.argv[1], sys.argv[2]
try:
    pid = dev.spawn([bid]); spawned = True
except frida.PermissionDeniedError:
    app = next(a for a in dev.enumerate_applications() if a.identifier == bid)
    assert app.pid, f'{bid} not running; launch it on the device first'
    pid = app.pid; spawned = False; print('attaching to running pid', pid, flush=True)
s = dev.attach(pid); sc = s.create_script(open(f'{D}/agent_app.bundle.js').read())
sc.on('message', lambda m, d: print(json.dumps(m.get('payload', m)), flush=True))
sc.load()
if spawned: dev.resume(pid)
time.sleep(3)
getattr(sc.exports_sync, mode)(*(['hello-from-sandbox'] if mode == 'baa' else []))
time.sleep(int(sys.argv[3]) if len(sys.argv) > 3 else 20)
